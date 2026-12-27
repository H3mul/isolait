// Package mounts implements the broker's mount primitive (design Decision 2): clone the source with
// open_tree, set nosuid/nodev (and rdonly) on the detached tree, then move_mount it into place. The flags
// are set before the mount is visible, so a read-only mount is never observable as writable, which
// `mount --bind` followed by `remount,ro` cannot guarantee because flag changes do not propagate.
//
// All functions must run in the broker's mount namespace (they need CAP_SYS_ADMIN there).
package mounts

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/H3mul/isolait/internal/plan"
	"golang.org/x/sys/unix"
)

const oPath = unix.O_PATH

// Attach mounts a non-recursive clone of the directory src at dst (which must exist and be a directory,
// not a symlink). Host submounts of src are not carried along. The mount is nosuid and nodev, and read-only
// when ro is set.
func Attach(src, dst string, ro bool) error {
	fd, err := syscall.Open(src, oPath|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer syscall.Close(fd)
	return attachFD(fd, src, dst, ro)
}

// attachFD is Attach for an already opened (and validated) source directory; name is for messages only.
func attachFD(fd int, src, dst string, ro bool) error {
	tree, err := clone(fd, src, ro)
	if err != nil {
		return err
	}
	defer syscall.Close(tree)
	// No MOVE_MOUNT_T_SYMLINKS: a symlink at dst is not followed, so it cannot redirect the mount.
	if err := unix.MoveMount(tree, "", unix.AT_FDCWD, dst, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fmt.Errorf("move_mount to %s: %w", dst, err)
	}
	return nil
}

// clone returns a detached, non-recursive copy of the mount below the open file or directory fd, with its flags set. It
// is private: a copy that shared its peer group would repeat every mount made on it in the place it was copied from.
func clone(fd int, src string, ro bool) (int, error) {
	tree, err := unix.OpenTree(fd, "", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_EMPTY_PATH)
	if err != nil {
		return -1, fmt.Errorf("open_tree %s: %w", src, err)
	}
	a := unix.MountAttr{Attr_set: unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV, Propagation: unix.MS_PRIVATE}
	if ro {
		a.Attr_set |= unix.MOUNT_ATTR_RDONLY
	}
	if err := unix.MountSetattr(tree, "", unix.AT_EMPTY_PATH, &a); err != nil {
		syscall.Close(tree)
		return -1, fmt.Errorf("mount_setattr %s: %w", src, err)
	}
	return tree, nil
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidName reports whether s can be a /workspaces/<name> entry.
func ValidName(s string) bool { return nameRe.MatchString(s) && !strings.Contains(s, "..") }

// NameFor derives a workspace name from a directory: its basename with unsafe characters replaced.
func NameFor(dir string) string {
	b := regexp.MustCompile(`[^A-Za-z0-9._-]+`).ReplaceAllString(filepath.Base(filepath.Clean(dir)), "-")
	b = strings.TrimLeft(strings.Trim(b, "-"), ".")
	if len(b) > 64 {
		b = b[:64]
	}
	if !ValidName(b) {
		return "workspace"
	}
	return b
}

// HasIsolaitDir reports whether src has a .isolait entry at its root (of any type: a symlink or file named
// .isolait is still masked or refused, never ignored).
func HasIsolaitDir(src string) (bool, error) {
	_, err := os.Lstat(filepath.Join(src, ".isolait"))
	if os.IsNotExist(err) {
		return false, nil
	}
	return err == nil, err
}

// Unmount lazily detaches dst and everything mounted below it (a workspace with its .isolait mask stacked
// on it cannot be removed with a plain umount; see spike 1.9).
func Unmount(dst string) error { return syscall.Unmount(dst, syscall.MNT_DETACH) }

// MountWorkspace mounts src at stage/name (stage is the broker's shared stage directory), read-only if ro,
// and layers the empty read-only directory emptyDir over src/.isolait if there is one, so the sandbox never
// sees the workspace's isolait config or state. A read-write mount also gets the layers of the workspace guard. The
// mount is put together beside the stage and moved there complete: the agent never sees it without its layers, and so
// cannot keep an unguarded directory open. On any failure nothing stays mounted. An existing stage/name is a collision
// error. A src that is a regular file is mounted as stage/name, read-only.
func MountWorkspace(stage, name, src string, ro bool, emptyDir string, deny *DenyList, guard Guard, hold ...Hold) (m Mounted, err error) {
	if !ValidName(name) {
		return m, fmt.Errorf("invalid workspace name %q", name)
	}
	fd, err := OpenSource(src)
	if err != nil {
		return m, err
	}
	defer syscall.Close(fd)
	if t, err := typeOf(fd); err != nil {
		return m, err
	} else if t == syscall.S_IFREG {
		if !ro {
			return m, fmt.Errorf("%s is a file, and a single file is mounted read-only", src)
		}
		return m, mountFile(stage, name, src, fd, deny)
	}
	if deny != nil {
		if err := deny.Check(fd); err != nil {
			return m, err
		}
	}
	// everything below goes through the descriptor, not the path
	via := fmt.Sprintf("/proc/self/fd/%d", fd)
	hasIsolait, err := HasIsolaitDir(via)
	if err != nil {
		return m, err
	}
	if hasIsolait {
		if fi, err := os.Lstat(filepath.Join(via, ".isolait")); err != nil || !fi.IsDir() {
			return m, fmt.Errorf("%s/.isolait is not a plain directory; refusing to mount a workspace whose isolait config cannot be masked", src)
		}
	}
	real, err := os.Readlink(via)
	if err != nil {
		return m, err
	}
	dst := filepath.Join(stage, name)
	if err := os.Mkdir(dst, 0o755); err != nil {
		if os.IsExist(err) {
			return m, fmt.Errorf("workspace name %q is already in use", name)
		}
		return m, err
	}
	build, err := os.MkdirTemp(filepath.Dir(stage), "build")
	if err != nil {
		os.Remove(dst)
		return m, err
	}
	defer os.Remove(build)
	if err := attachFD(fd, src, build, ro); err != nil {
		os.Remove(dst)
		return m, err
	}
	defer func() {
		if err != nil {
			Unmount(build)
			os.Remove(dst)
		}
	}()
	root, err := unix.Open(build, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return m, err
	}
	defer unix.Close(root)
	if !ro {
		m = guard.layers(root, real, hold)
	}
	layers := m.Layers
	m.Layers = nil
	for _, l := range layers {
		if l.Kind == plan.Held {
			if err := Overlay(root, l.Dst, layerOf(hold, l.Dst)); err != nil { // the session goes on, and says so
				m.Notes = append(m.Notes, NotHeld(real, l.Dst, err.Error()))
				continue
			}
		} else if err := Cover(root, l.Dst, l.RO); err != nil {
			return m, fmt.Errorf("guarding %s: %w", l.Src, err)
		}
		m.Layers = append(m.Layers, l)
	}
	if hasIsolait {
		if err := CoverWith(root, ".isolait", emptyDir); err != nil {
			return m, fmt.Errorf("masking .isolait: %w", err)
		}
		m.Layers = append(m.Layers, plan.Entry{Kind: plan.Mask, Src: emptyDir, Dst: ".isolait", RO: true})
	}
	if err := unix.Mount(build, dst, "", unix.MS_MOVE, ""); err != nil {
		return m, fmt.Errorf("moving %s into place: %w", src, err)
	}
	return m, nil
}

func layerOf(hold []Hold, rel string) string {
	for _, h := range hold {
		if h.Rel == rel {
			return h.Layer
		}
	}
	return ""
}
