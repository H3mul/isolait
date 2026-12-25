// Package held keeps what a session writes into folders that git ignores: one overlay layer per folder, below the state
// directory, and the way to copy a layer to the host when the user lets it out.
package held

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"syscall"

	"github.com/H3mul/isolait/internal/mounts"
	"golang.org/x/sys/unix"
)

// Max is how many folders of a project are held.
const Max = 64

// Set is the layers of one project. The kept ones belong to one session at a time, because two overlays on one layer
// have no defined result; another session in the same project gets temporary ones.
type Set struct {
	Temporary bool
	dir       string
	lock      *os.File
}

// Open takes the kept layers in dir, or makes temporary ones named after the session sid when another session has them.
func Open(dir, sid string) (*Set, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	kept, err := lock(filepath.Join(dir, "lock"))
	if err != nil {
		return nil, err
	}
	if kept != nil {
		sweep(dir)
		return &Set{dir: dir, lock: kept}, nil
	}
	tmp := filepath.Join(dir, "tmp-"+sid)
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return nil, err
	}
	own, err := lock(filepath.Join(tmp, "lock"))
	return &Set{Temporary: true, dir: tmp, lock: own}, err
}

// lock returns nil when another process holds it.
func lock(name string) (*os.File, error) {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if err == syscall.EWOULDBLOCK {
			return nil, nil
		}
		return nil, err
	}
	return f, nil
}

// sweep removes temporary layers whose session is gone.
func sweep(dir string) {
	old, _ := filepath.Glob(filepath.Join(dir, "tmp-*"))
	for _, d := range old {
		if f, err := lock(filepath.Join(d, "lock")); err == nil && f != nil {
			Remove(d)
			f.Close()
		}
	}
}

// Busy reports whether a session has the kept layers in dir.
func Busy(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, "lock")); err != nil {
		return false
	}
	f, err := lock(filepath.Join(dir, "lock"))
	if f != nil {
		f.Close()
	}
	return err != nil || f == nil
}

// Close gives the layers back; temporary ones are deleted.
func (s *Set) Close() {
	if s.Temporary {
		Remove(s.dir)
	}
	s.lock.Close()
}

func (s *Set) layer(rel string) string {
	sum := sha256.Sum256([]byte(rel))
	return filepath.Join(s.dir, hex.EncodeToString(sum[:8]))
}

// Layer returns the directory with the layer for the folder rel, made when it is missing: up holds what was written,
// work is the kernel's.
func (s *Set) Layer(rel string) (string, error) {
	l := s.layer(rel)
	for _, d := range []string{"up", "work"} {
		if err := os.MkdirAll(filepath.Join(l, d), 0o755); err != nil {
			return "", err
		}
	}
	return l, os.WriteFile(filepath.Join(l, "path"), []byte(rel), 0o600)
}

// Drop deletes the layer for the folder rel.
func (s *Set) Drop(rel string) error { return Remove(s.layer(rel)) }

// Paths lists the folders with a kept layer in dir: those something was written into, and the untouched ones.
func Paths(dir string) (written, untouched []string) {
	files, _ := filepath.Glob(filepath.Join(dir, "*", "path"))
	for _, f := range files {
		up, _ := os.ReadDir(filepath.Join(filepath.Dir(f), "up"))
		if b, err := os.ReadFile(f); err != nil {
			continue
		} else if len(up) > 0 {
			written = append(written, string(b))
		} else {
			untouched = append(untouched, string(b))
		}
	}
	sort.Strings(written)
	return written, untouched
}

// Remove deletes a directory tree, also one with directories nobody may read: the kernel leaves such a one in work.
func Remove(dir string) error {
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if d != nil && d.IsDir() {
			if fi, e := d.Info(); e == nil && fi.Mode().Perm()&0o700 != 0o700 {
				os.Chmod(p, 0o700)
			}
		}
		return nil
	})
	return os.RemoveAll(dir)
}

// Plan is what letting a folder out does to the host's one.
type Plan struct {
	Added    int      `json:"added"`
	Replaced int      `json:"replaced"`
	Deleted  int      `json:"deleted"`
	Skipped  int      `json:"skipped,omitempty"` // pipes, sockets and devices are not copied
	Sample   []string `json:"sample,omitempty"`  // the first changes
	ID       string   `json:"id"`                // differs when the layer changed
}

// Empty reports whether there is nothing to copy.
func (p Plan) Empty() bool { return p.Added+p.Replaced+p.Deleted == 0 }

// Look returns what Apply would do with the layer for rel on the host folder open at lower.
func (s *Set) Look(rel string, lower int) (Plan, error) { return s.walk(rel, lower, false) }

// Apply copies the layer for rel to the host folder open at lower. It follows no symlink on either side: the agent wrote
// the layer. When it fails, running it again finishes the work.
func (s *Set) Apply(rel string, lower int) (Plan, error) { return s.walk(rel, lower, true) }

type walker struct {
	upper, lower int
	apply        bool
	plan         Plan
	sum          io.Writer
}

func (s *Set) walk(rel string, lower int, apply bool) (Plan, error) {
	upper, err := unix.Open(filepath.Join(s.layer(rel), "up"), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return Plan{}, nil
	}
	if err != nil {
		return Plan{}, err
	}
	defer unix.Close(upper)
	h := sha256.New()
	w := &walker{upper: upper, lower: lower, apply: apply, sum: h}
	if err := w.dir(".", true); err != nil {
		return w.plan, err
	}
	w.plan.ID = hex.EncodeToString(h.Sum(nil))
	return w.plan, nil
}

func (w *walker) note(count *int, op, rel string) {
	*count++
	if len(w.plan.Sample) < 10 {
		w.plan.Sample = append(w.plan.Sample, op+" "+rel)
	}
}

func readNames(root int, rel string) ([]string, error) {
	fd, err := mounts.OpenIn(root, rel, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), rel)
	defer f.Close()
	n, err := f.Readdirnames(-1)
	sort.Strings(n)
	return n, err
}

// stat looks at rel without following it; ok is false when it does not exist.
func stat(root int, rel string) (st unix.Stat_t, ok bool, err error) {
	fd, err := mounts.OpenIn(root, rel, unix.O_PATH|unix.O_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) { // ELOOP: below a link
		return st, false, nil
	}
	if err != nil {
		return st, false, err
	}
	defer unix.Close(fd)
	return st, true, unix.Fstat(fd, &st)
}

func kind(st unix.Stat_t) uint32 { return st.Mode & unix.S_IFMT }

// dir handles the directory rel of the layer; there tells whether the host has a directory there that it covers.
func (w *walker) dir(rel string, there bool) error {
	names, err := readNames(w.upper, rel)
	if err != nil {
		return fmt.Errorf("reading the held %s: %w", rel, err)
	}
	if there && w.opaque(rel) { // the agent deleted the directory and made it again
		host, err := readNames(w.lower, rel)
		if err != nil {
			return err
		}
		for _, n := range host {
			if i := sort.SearchStrings(names, n); i == len(names) || names[i] != n {
				if err := w.remove(path.Join(rel, n)); err != nil {
					return err
				}
			}
		}
	}
	for _, n := range names {
		p := path.Join(rel, n)
		st, ok, err := stat(w.upper, p)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		fmt.Fprintf(w.sum, "%q %o %d %d.%d\n", p, st.Mode, st.Size, st.Mtim.Sec, st.Mtim.Nsec)
		old, exists, err := stat(w.lower, p)
		if err != nil {
			return err
		}
		switch kind(st) {
		case unix.S_IFCHR:
			if st.Rdev != 0 {
				w.plan.Skipped++
			} else if exists { // the kernel's mark for a deleted file
				if err := w.remove(p); err != nil {
					return err
				}
			}
		case unix.S_IFDIR:
			covers := exists && kind(old) == unix.S_IFDIR
			if exists && !covers {
				if err := w.remove(p); err != nil {
					return err
				}
			}
			if w.apply && !covers {
				if err := w.mkdir(p, st); err != nil {
					return err
				}
			}
			if err := w.dir(p, covers); err != nil {
				return err
			}
		case unix.S_IFREG, unix.S_IFLNK:
			if exists && kind(old) == unix.S_IFDIR {
				if err := w.remove(p); err != nil {
					return err
				}
				exists = false
			}
			if exists {
				w.note(&w.plan.Replaced, "M", p)
			} else {
				w.note(&w.plan.Added, "A", p)
			}
			if w.apply {
				if err := w.copy(p, st); err != nil {
					return fmt.Errorf("copying %s: %w", p, err)
				}
			}
		default:
			w.plan.Skipped++
		}
	}
	return nil
}

func (w *walker) opaque(rel string) bool {
	fd, err := mounts.OpenIn(w.upper, rel, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	b := make([]byte, 4)
	n, err := unix.Fgetxattr(fd, "user.overlay.opaque", b)
	return err == nil && n > 0 && b[0] == 'y'
}

// remove counts the files at and below rel on the host and deletes them.
func (w *walker) remove(rel string) error {
	names, err := readNames(w.lower, rel)
	if err != nil || len(names) == 0 {
		w.note(&w.plan.Deleted, "D", rel)
	}
	var count func(string)
	count = func(d string) {
		sub, err := readNames(w.lower, d)
		if err != nil || len(sub) == 0 {
			w.note(&w.plan.Deleted, "D", d)
			return
		}
		for _, n := range sub {
			count(path.Join(d, n))
		}
	}
	for _, n := range names {
		count(path.Join(rel, n))
	}
	if !w.apply {
		return nil
	}
	parent, err := mounts.OpenIn(w.lower, path.Dir(rel), unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	return Remove(fmt.Sprintf("/proc/self/fd/%d/%s", parent, path.Base(rel)))
}

func (w *walker) mkdir(rel string, st unix.Stat_t) error {
	parent, err := mounts.OpenIn(w.lower, path.Dir(rel), unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	return unix.Mkdirat(parent, path.Base(rel), st.Mode&0o777|0o700)
}

// copy writes a new file or link beside its place and renames it there.
func (w *walker) copy(rel string, st unix.Stat_t) error {
	parent, err := mounts.OpenIn(w.lower, path.Dir(rel), unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	r := make([]byte, 8)
	rand.Read(r)
	tmp := ".isolait-" + hex.EncodeToString(r)
	if kind(st) == unix.S_IFLNK {
		from, err := mounts.OpenIn(w.upper, path.Dir(rel), unix.O_PATH|unix.O_DIRECTORY)
		if err != nil {
			return err
		}
		defer unix.Close(from)
		b := make([]byte, unix.PathMax)
		n, err := unix.Readlinkat(from, path.Base(rel), b)
		if err != nil {
			return err
		}
		if err := unix.Symlinkat(string(b[:n]), parent, tmp); err != nil {
			return err
		}
	} else if err := w.copyFile(rel, st, parent, tmp); err != nil {
		unix.Unlinkat(parent, tmp, 0)
		return err
	}
	if err := unix.Renameat(parent, tmp, parent, path.Base(rel)); err != nil {
		unix.Unlinkat(parent, tmp, 0)
		return err
	}
	return nil
}

func (w *walker) copyFile(rel string, st unix.Stat_t, parent int, tmp string) error {
	in, err := mounts.OpenIn(w.upper, rel, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return err
	}
	src := os.NewFile(uintptr(in), rel)
	defer src.Close()
	out, err := unix.Openat(parent, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	dst := os.NewFile(uintptr(out), tmp)
	defer dst.Close()
	if _, err := io.Copy(dst, src); err != nil {
		return err
	}
	if err := dst.Chmod(fs.FileMode(st.Mode & 0o777)); err != nil {
		return err
	}
	t := []unix.Timespec{{Sec: st.Mtim.Sec, Nsec: st.Mtim.Nsec}, {Sec: st.Mtim.Sec, Nsec: st.Mtim.Nsec}}
	return unix.UtimesNanoAt(parent, tmp, t, unix.AT_SYMLINK_NOFOLLOW)
}
