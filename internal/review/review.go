// Package review records what a project looked like when the user last reviewed it, outside the sandbox, and lists what
// differs now. The record is a bare git repository of isolait's own that refers to the project's objects instead of
// copying them, with an index of its own: git does the hashing and comparing, but never with the project's settings,
// which the agent can change and which can name programs to run.
package review

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/H3mul/isolait/internal/mounts"
)

// ErrNoGit means that git does not track the project, so there is nothing to review with.
var ErrNoGit = errors.New("the project is not tracked by git")

// maxStored is the size above which a file that the project's repository does not have is recorded by hash only.
const maxStored = 1 << 20

// Store is the record of one project.
type Store struct {
	dir     string // <state>/workspaces/<id>/review
	project string // real path of the directory that is mounted
	git     string
	guard   mounts.Guard
	content bool            // snapshots: every file is stored, and nothing refers to the project's objects
	ctx     context.Context // snapshots: ends the git that runs; nil for none
	state   State           // what is known about the repository; filled by locate or from a saved state
}

// State is the project at one moment. The index and the object list are in files beside it.
type State struct {
	Taken     time.Time
	Top       string // the root of the working tree
	Sub       string // the project relative to Top; "" when it is Top
	GitDir    string // found once: the agent can change where the project says it is
	CommonDir string
	Own       bool              // git's data lies in the project, so the agent can change it
	SHA256    bool              // the repository's object format
	Tree      string            // the files
	Staged    string            // what the project's own index holds
	Refs      map[string]string // branches, tags and HEAD
	NoRefs    string            // why Refs could not be read
	Guard     map[string]string // files that tools outside the sandbox run or obey, .git included: "mode id"
	GuardList []string          // the guard_files that Guard includes
	Nested    []string          // repositories below the project
	Ignored   []string          // ignored files and folders ("dir/"), topmost only
	Rules     string            // the ignore rules, as patterns relative to Top
	Notes     []string          // what could not be compared
	Bad       []string          // objects whose content does not match their name
	Sessions  int               // sessions counted when it was taken
}

// Open returns the store of the project at the real path project; nothing is created yet.
func Open(stateDir, id, project string, guard mounts.Guard) (*Store, error) {
	git := guard.Git
	if git == "" {
		return nil, errors.New("git was not found")
	}
	return &Store{dir: filepath.Join(stateDir, "workspaces", id, "review"), project: project, git: git, guard: guard}, nil
}

func (s *Store) file(name string) string { return filepath.Join(s.dir, name) }

// lock makes one process at a time work on the record.
func (s *Store) lock() (func(), error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(s.dir), "path"), []byte(s.project), 0o600); err != nil { // for `isolait workspace list`
		return nil, err
	}
	f, err := os.OpenFile(s.file("lock"), os.O_CREATE|os.O_RDWR|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	for s.ctx != nil { // the wait for another start counts too
		if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
			return func() { f.Close() }, nil
		}
		select {
		case <-s.ctx.Done():
			f.Close()
			return nil, s.stopped(nil)
		case <-time.After(50 * time.Millisecond):
		}
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// load reads a saved state ("reviewed" or "shown"); ok is false when there is none.
func (s *Store) load(name string) (st State, ok bool, err error) {
	b, err := os.ReadFile(s.file(name + ".json"))
	if errors.Is(err, os.ErrNotExist) {
		return st, false, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	return st, err == nil, err
}

func (s *Store) save(name string, st State) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := s.file(name + ".json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.file(name+".json"))
}

// sessions counts the sessions that worked in the project. A line is added before a session starts.
func (s *Store) sessions() int {
	b, _ := os.ReadFile(s.file("sessions"))
	return strings.Count(string(b), "\n")
}

// online reports whether one of them was started with access to the project's remotes.
func (s *Store) online() bool {
	b, _ := os.ReadFile(s.file("sessions"))
	return strings.Contains(string(b), " online\n")
}

// Remotes returns the hosts of the project's remotes. Call it after Begin.
func (s *Store) Remotes() []string {
	out, _, _ := s.plain(nil, "config", "--file", filepath.Join(s.state.CommonDir, "config"), "--get-regexp", `^remote\..*\.(push)?url$`)
	var hosts []string
	for _, l := range strings.Split(string(out), "\n") {
		_, u, _ := strings.Cut(l, " ")
		if _, rest, ok := strings.Cut(u, "://"); ok {
			u, _, _ = strings.Cut(rest, "/")
		} else if h, _, ok := strings.Cut(u, ":"); ok { // user@host:path
			u = h
		} else {
			continue
		}
		u = u[strings.LastIndex(u, "@")+1:]
		if h, _, ok := strings.Cut(u, ":"); ok {
			u = h
		}
		hosts = append(hosts, u)
	}
	return hosts
}

// Begin is called before a session starts in the project, or before the project is mounted into one. The first time it
// records the project's state; skip leaves that out. The error says why there is no record; the session can start
// anyway, and from then on nothing in the project counts as reviewed until the user says so. online tells, given the
// hosts of the project's remotes, whether the session can reach one.
func (s *Store) Begin(skip bool, online func(hosts []string) bool, progress func()) error {
	if err := s.locate(); err != nil {
		return err
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	_, ok, err := s.load("reviewed")
	if err == nil && !ok {
		switch {
		case s.sessions() > 0:
			err = errors.New("an earlier session ran here without a record")
		case skip:
			err = errors.New("skipped with --no-review")
		default:
			progress()
			if err = s.first(); err != nil {
				os.Remove(s.file("reviewed.json"))
			}
		}
	}
	f, ferr := os.OpenFile(s.file("sessions"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if ferr != nil {
		return ferr
	}
	defer f.Close()
	mark := ""
	if online(s.Remotes()) {
		mark = " online"
	}
	if _, ferr := fmt.Fprintf(f, "%s%s\n", time.Now().Format(time.RFC3339), mark); ferr != nil {
		return ferr
	}
	return err
}

func (s *Store) first() error {
	st, err := s.scan(State{}, "reviewed", true)
	if err != nil {
		return err
	}
	return s.save("reviewed", st)
}

// Compare lists what differs from the last reviewed state. show remembers the present state as the one Accept takes.
func (s *Store) Compare(show bool) (*Report, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	base, known, err := s.load("reviewed")
	if err != nil {
		return nil, fmt.Errorf("the record cannot be read: %w", err)
	}
	if known {
		s.state = base // where the repository is was found before the agent ran
	} else if err := s.locate(); err != nil {
		return nil, err
	}
	s.guard.Files = compact(append(append([]string{}, s.guard.Files...), base.GuardList...))
	name := "count"
	if show {
		name = "shown"
	}
	now, err := s.scan(base, name, !known)
	if err != nil {
		return nil, err
	}
	r, err := s.report(base, now, known, show)
	if err != nil {
		return nil, err
	}
	if show {
		return r, s.save("shown", now)
	}
	return r, nil
}

// Accept makes the state last shown the reviewed one: what the agent wrote since stays unreviewed.
func (s *Store) Accept() (State, error) {
	unlock, err := s.lock()
	if err != nil {
		return State{}, err
	}
	defer unlock()
	st, ok, err := s.load("shown")
	if err != nil {
		return st, err
	}
	if !ok {
		return st, errors.New("nothing was shown since the last `isolait review --done`: run `isolait review` first")
	}
	b, err := os.ReadFile(s.file("sessions"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return st, err
	}
	lines := strings.SplitAfter(string(b), "\n") // sessions started after it was shown stay counted
	rest := strings.Join(lines[min(st.Sessions, len(lines)):], "")
	for _, ext := range []string{".index", ".objects", ".json"} { // the .json file last: it is what makes a state count
		if err := os.Rename(s.file("shown"+ext), s.file("reviewed"+ext)); err != nil {
			return st, err
		}
	}
	if err := os.WriteFile(s.file("sessions"), []byte(rest), 0o600); err != nil {
		return st, err
	}
	s.state = st
	s.prune(st)
	return st, nil
}

// Exists reports whether anything was recorded or counted for the project.
func (s *Store) Exists() bool {
	_, err := os.Stat(s.dir)
	return err == nil
}

// locate finds the project's repository without running git, which could obey the project's settings.
func (s *Store) locate() error {
	for top := s.project; ; top = filepath.Dir(top) {
		fi, err := os.Lstat(filepath.Join(top, ".git"))
		if err == nil {
			st := State{Top: top, GitDir: filepath.Join(top, ".git")}
			if rel, _ := filepath.Rel(top, s.project); rel != "." {
				st.Sub = rel
			}
			if fi.Mode().IsRegular() {
				b, err := readSmall(st.GitDir)
				p, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: ")
				if err != nil || !ok {
					return fmt.Errorf("%s does not name a repository", st.GitDir)
				}
				st.GitDir = join(top, p)
			}
			if st.GitDir, err = filepath.EvalSymlinks(st.GitDir); err != nil {
				return err
			}
			st.CommonDir = st.GitDir
			if b, err := readSmall(filepath.Join(st.GitDir, "commondir")); err == nil {
				if st.CommonDir, err = filepath.EvalSymlinks(join(st.GitDir, strings.TrimSpace(string(b)))); err != nil {
					return err
				}
			}
			if fi, err := os.Stat(filepath.Join(st.CommonDir, "objects")); err != nil || !fi.IsDir() {
				if top == s.project {
					return fmt.Errorf("%s is not a git repository", st.CommonDir)
				}
				continue
			}
			st.Own = under(st.GitDir, s.project) || under(st.CommonDir, s.project)
			out, _, _ := s.plain(nil, "config", "--file", filepath.Join(st.CommonDir, "config"), "--get", "extensions.objectformat")
			st.SHA256 = strings.TrimSpace(string(out)) == "sha256"
			s.state = st
			return nil
		}
		if top == "/" {
			return ErrNoGit
		}
	}
}

func join(base, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(base, p)
}

func under(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// readSmall reads a regular file of at most 1 MB.
func readSmall(path string) ([]byte, error) { return readFile(path, maxStored) }

// readFile reads a regular file of at most max bytes; a named pipe or a link in its place must not hang the review or
// lead it elsewhere.
func readFile(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, fmt.Errorf("%s is not a regular file of at most %d MB", path, max>>20)
	}
	return io.ReadAll(io.LimitReader(f, max))
}

// Available reports whether git can be used at all.
func Available(git string) bool { _, err := exec.LookPath(git); return git != "" && err == nil }
