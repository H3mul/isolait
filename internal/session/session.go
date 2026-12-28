// Package session names sessions and owns their runtime directories. A session id is
// <workdir-basename>-<4 hex>, fixed for the session's life; its runtime directory (control socket and
// pid file) is private to the user and never mounted into the sandbox.
package session

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
)

var (
	badChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	idRe     = regexp.MustCompile(`^[A-Za-z0-9._-]+-[0-9a-f]{4}$`)
)

// maxBase keeps the control socket path well under the 108-byte sockaddr_un limit.
const maxBase = 24

// Base turns a directory name into the id prefix: unsafe characters become '-', never empty.
func Base(workdir string) string {
	b := badChars.ReplaceAllString(filepath.Base(filepath.Clean(workdir)), "-")
	b = strings.Trim(b, "-.")
	if len(b) > maxBase {
		b = strings.TrimRight(b[:maxBase], "-.")
	}
	if b == "" {
		b = "ws"
	}
	return b
}

// NewID returns <base>-<4 hex> for workdir, retrying while taken reports a collision.
func NewID(workdir string, taken func(id string) bool) (string, error) {
	base := Base(workdir)
	for i := 0; i < 64; i++ {
		var r [2]byte
		if _, err := rand.Read(r[:]); err != nil {
			return "", err
		}
		id := base + "-" + hex.EncodeToString(r[:])
		if !taken(id) {
			return id, nil
		}
	}
	return "", fmt.Errorf("no free session id for %q after 64 tries", base)
}

// ValidID reports whether s has the shape NewID produces (ids are used in paths, so be strict).
func ValidID(s string) bool { return idRe.MatchString(s) && !strings.Contains(s, "..") }

// RuntimeBase is where session runtime directories live: $XDG_RUNTIME_DIR/isolait, else /tmp/isolait-<uid>.
// It is created private (0700) and verified, because /tmp is shared with other users.
func RuntimeBase() (string, error) {
	p := filepath.Join("/tmp", fmt.Sprintf("isolait-%d", os.Getuid()))
	if x := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(x) {
		p = filepath.Join(x, "isolait")
	}
	return p, EnsurePrivateDir(p)
}

// EnsurePrivateDir creates dir (0700) if missing and fails unless it is a real directory owned by the
// current user with no group or other access. It refuses symlinks.
func EnsurePrivateDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.IsDir():
		return fmt.Errorf("%s is not a directory (symlink or file); refusing to use it", dir)
	case !ok || int(st.Uid) != os.Getuid():
		return fmt.Errorf("%s is not owned by you; refusing to use it", dir)
	case fi.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%s has mode %o, want 0700; refusing to use it", dir, fi.Mode().Perm())
	}
	return nil
}

// Dir is one session's runtime directory under base.
func Dir(base, id string) string { return filepath.Join(base, id) }

// SocketPath is the session's control socket.
func SocketPath(base, id string) string { return filepath.Join(Dir(base, id), "control.sock") }

// AttachPath is the session's attach socket: the framed terminal stream for attach and exec.
func AttachPath(base, id string) string { return filepath.Join(Dir(base, id), "attach.sock") }

// Create makes the runtime directory for a new session and returns its id, which none of taken knows. The id is reserved by the
// directory itself (mkdir is atomic), so two concurrent starts cannot share one.
func Create(base, workdir string, taken ...func(id string) bool) (id string, err error) {
	if err := EnsurePrivateDir(base); err != nil {
		return "", err
	}
	for i := 0; i < 64; i++ {
		id, err = NewID(workdir, func(id string) bool {
			return slices.ContainsFunc(taken, func(f func(string) bool) bool { return f(id) })
		})
		if err != nil {
			return "", err
		}
		if err = os.Mkdir(Dir(base, id), 0o700); err == nil {
			return id, nil
		} else if !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	return "", fmt.Errorf("no free session id for %q", Base(workdir))
}

// CreateAs makes the runtime directory for a session that has the name id already; it fails with os.ErrExist when there
// is one, so of two that try, one gets it.
func CreateAs(base, id string) error {
	if !ValidID(id) {
		return fmt.Errorf("invalid session id %q", id)
	}
	if err := EnsurePrivateDir(base); err != nil {
		return err
	}
	unlock, err := Lock(base)
	if err != nil {
		return err
	}
	defer unlock()
	return os.Mkdir(Dir(base, id), 0o700)
}

// Lock keeps what a dead session left from being removed while a new session takes its name.
func Lock(base string) (unlock func(), err error) {
	d, err := os.Open(base)
	if err != nil {
		return nil, err
	}
	for err = syscall.EINTR; err == syscall.EINTR; {
		err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX)
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return func() { d.Close() }, nil
}

// List returns the ids that have a runtime directory, sorted.
func List(base string) ([]string, error) {
	ents, err := os.ReadDir(base)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range ents {
		if e.IsDir() && ValidID(e.Name()) {
			ids = append(ids, e.Name())
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// Remove deletes a session's runtime directory.
func Remove(base, id string) error {
	if !ValidID(id) {
		return fmt.Errorf("invalid session id %q", id)
	}
	return os.RemoveAll(Dir(base, id))
}

// Touch records that the user just used the session (attach or detach): the modification time of its
// `used` file is the recency that decides which session a command without --sid acts on.
func Touch(base, id string) error {
	p := filepath.Join(Dir(base, id), "used")
	now := time.Now()
	if err := os.Chtimes(p, now, now); err == nil {
		return nil
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// Used is when the session was last used; ok is false when it never was (callers fall back to its start).
func Used(base, id string) (t time.Time, ok bool) {
	fi, err := os.Stat(filepath.Join(Dir(base, id), "used"))
	if err != nil {
		return time.Time{}, false
	}
	return fi.ModTime(), true
}
