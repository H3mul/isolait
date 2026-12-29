package mounts

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Source is a file or folder that the agent may ask for, as it was when the user was asked.
type Source struct {
	Path    string // with links resolved
	Dir     bool
	Windows bool   // on a drive of Windows, which can start what is written there
	Same    string // which file or folder it is, whatever its path is later
}

// errNotByRequest is one answer for what does not exist and for what is not given: the agent does not learn which.
var errNotByRequest = errors.New("no file or folder there can be requested")

var (
	// systemDirs have sockets, devices and processes in them, or the home of root.
	systemDirs = []string{"/proc", "/sys", "/dev", "/run", "/boot", "/root"}
	keyDirs    = []string{".isolait", ".ssh", ".gnupg", ".aws", ".kube", ".docker"}
	drive      = regexp.MustCompile(`^/mnt/[A-Za-z](/|$)`)
)

// Requestable looks at a path of the host that the agent named. What it refuses, the user can still mount by typing.
// home is the user's, own are isolait's directories and credential says whether a file name looks like one of a login.
func Requestable(path, home string, own []string, credential func(name string) bool) (s Source, err error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return s, errNotByRequest
	}
	fi, err := os.Lstat(real)
	if err != nil || !fi.IsDir() && !fi.Mode().IsRegular() {
		return s, errNotByRequest
	}
	closed := slices.Concat(systemDirs, own)
	for _, p := range []string{filepath.Clean(path), real} { // ~/.config/x can be a link to somewhere else, and the other way round
		if !openPath(p, home, closed) || !fi.IsDir() && credential(strings.ToLower(filepath.Base(p))) {
			return s, errNotByRequest
		}
	}
	if fi.IsDir() { // nor a folder with one of these in it
		for _, c := range append(closed, home, "/tmp") {
			if above(c)[idOf(fi)] {
				return s, errNotByRequest
			}
		}
	}
	return Source{Path: real, Dir: fi.IsDir(), Windows: drive.MatchString(real), Same: idOf(fi).String()}, nil
}

// openPath goes down the path and stops at what is closed. Directories are compared by identity, because the same one can
// be reached in several ways: /mnt/wslg/distro is the whole system again.
func openPath(path, home string, closed []string) bool {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	win := drive.MatchString(path)
	if win && (len(parts) < 3 || strings.EqualFold(parts[2], "Users") && len(parts) < 5) {
		return false // the drive, all users, or the home of one
	}
	hides := false // the directory so far is a home, or /tmp: hidden entries hold logins and sockets
	for i, name := range parts {
		if hides && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "ssh-")) || slices.Contains(keyDirs, strings.ToLower(name)) {
			return false
		}
		if win && (strings.EqualFold(name, "AppData") || strings.ContainsAny(name, "~:") || strings.TrimRight(name, ". ") != name) {
			return false // also the other names that Windows has for one file
		}
		fi, err := os.Stat("/" + filepath.Join(parts[:i+1]...))
		if err != nil {
			return false
		}
		if slices.ContainsFunc(closed, func(c string) bool { return sameDir(c, fi) }) {
			return false
		}
		hides = sameDir(home, fi) || sameDir("/tmp", fi) || win && i == 3 && strings.EqualFold(parts[2], "Users")
	}
	return true
}

func sameDir(p string, fi os.FileInfo) bool {
	c, err := os.Stat(p)
	return err == nil && os.SameFile(c, fi)
}

func idOf(fi os.FileInfo) id {
	st := fi.Sys().(*syscall.Stat_t)
	return id{uint64(st.Dev), st.Ino}
}

func (i id) String() string { return fmt.Sprintf("%d:%d", i.dev, i.ino) }

// above are the directory dir and all that contain it; none when it does not exist.
func above(dir string) map[id]bool {
	out := map[id]bool{}
	real, err := filepath.EvalSymlinks(dir)
	for ; err == nil; real = filepath.Dir(real) {
		var fi os.FileInfo
		if fi, err = os.Stat(real); err == nil {
			out[idOf(fi)] = true
		}
		if real == "/" {
			break
		}
	}
	return out
}

// Only returns a list that refuses every source but the one whose Source.Same is given.
func (d *DenyList) Only(same string) *DenyList {
	c := *d
	c.only = same
	return &c
}

// mountFile mounts the single file open as fd at stage/name, always read-only; with replace in place of the mount there.
func mountFile(stage, name, src string, fd int, deny *DenyList, replace bool) error {
	if deny != nil {
		if err := deny.checkFile(fd, src); err != nil {
			return err
		}
	}
	dst := filepath.Join(stage, name)
	if replace {
		tree, err := clone(fd, src, true)
		if err != nil {
			return err
		}
		defer unix.Close(tree)
		return swap(tree, "", dst)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL, 0o444)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("workspace name %q is already in use", name)
		}
		return err
	}
	f.Close()
	if err := attachFD(fd, src, dst, true); err != nil {
		os.Remove(dst)
		return err
	}
	return nil
}

// checkFile vets an open file: nothing out of isolait's own directories.
func (d *DenyList) checkFile(fd int, src string) error {
	real, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return err
	}
	dir, err := syscall.Open(filepath.Dir(real), oPath|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(dir)
	var st syscall.Stat_t
	var now unix.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if err := unix.Fstatat(dir, filepath.Base(real), &now, unix.AT_SYMLINK_NOFOLLOW); err != nil || (id{uint64(st.Dev), st.Ino}) != (id{uint64(now.Dev), now.Ino}) {
		return fmt.Errorf("%s was replaced meanwhile; try again", src)
	}
	if err := d.checkOnly(id{uint64(st.Dev), st.Ino}); err != nil {
		return err
	}
	chain, err := chainOf(dir)
	if err != nil {
		return err
	}
	for i, e := range d.list {
		if e.inside && slices.Contains(chain, d.self[i]) {
			return fmt.Errorf("refusing to mount a file inside %s", e.path)
		}
	}
	return nil
}

func (d *DenyList) checkOnly(got id) error {
	if d.only != "" && d.only != got.String() {
		return errors.New("it is not the file or folder that the user was shown")
	}
	return nil
}
