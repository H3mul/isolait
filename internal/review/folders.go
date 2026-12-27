package review

import (
	"errors"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/H3mul/isolait/internal/held"
	"golang.org/x/sys/unix"
)

// HeldDir is where the layers of the project's held folders are.
func (s *Store) HeldDir() string { return filepath.Join(filepath.Dir(s.dir), "held") }

// Folders returns the topmost folders of the project that git ignores now, to be held in the sandbox, and what is left
// out and why. A folder that the project's .gitignore names plainly ("node_modules/") and that does not exist is made
// first: a layer needs something to cover, and git does not show an empty folder.
func (s *Store) Folders() (folders, notes []string, err error) {
	if err := s.locate(); err != nil {
		return nil, nil, err
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	if err := s.prepare(); err != nil {
		return nil, nil, err
	}
	root, err := unix.Open(s.project, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(root)
	guarded := s.guard.Candidates(root, s.project)
	b, _ := readSmall(filepath.Join(s.project, ".gitignore"))
	for _, l := range strings.Split(string(b), "\n") {
		n, dir := strings.CutSuffix(strings.TrimRight(l, " \r"), "/")
		n = strings.TrimPrefix(n, "/")
		if !dir || n == "" || strings.ContainsAny(n, "/*?[]\\!#") || n == ".." || gitNamed(n) || n == ".isolait" || holdsGuarded(n, guarded) {
			continue
		}
		os.Mkdir(filepath.Join(s.project, n), 0o755) // fails when it exists, also as a file or link
	}
	if err := s.useProjectRules(); err != nil {
		return nil, nil, err
	}
	out, err := s.projectIndex("folders", s.scoped([]string{"-c", "core.excludesFile=" + s.file("rules"), "ls-files", "-z", "--others", "--ignored", "--directory", "--exclude-standard"})...)
	if err != nil {
		return nil, nil, err
	}
	var dirs []string
	for _, p := range split(out) {
		if d, ok := strings.CutSuffix(p, "/"); ok && s.rel(d) != "" && path.Clean(s.rel(d)) != ".isolait" {
			dirs = append(dirs, d)
		}
	}
	itself, err := s.ignored(dirs)
	if err != nil {
		return nil, nil, err
	}
	slices.Sort(dirs) // a folder before what is in it
	for _, d := range dirs {
		switch r := s.rel(d); {
		case holdsAny(folders, r): // git lists it too when the folder has a .gitignore of its own with "*", as .venv and .pytest_cache do
		case !itself[d]: // git ignores what is in it now, not the folder: a new file there may be real work
			notes = append(notes, r+" is not held: git ignores files in it, but not the folder")
		case len(folders) == held.Max:
			notes = append(notes, r+" is not held: only the first "+strconv.Itoa(held.Max)+" ignored folders are")
		default:
			folders = append(folders, r)
		}
	}
	written, _ := held.Paths(s.HeldDir())
	for _, p := range written {
		if !slices.Contains(folders, p) {
			notes = append(notes, "what earlier sessions wrote into "+p+" is kept but not shown, because that folder is not held now; it comes back when git ignores the folder again, and `isolait workspace forget` deletes it")
		}
	}
	return folders, notes, nil
}

// holdsAny tells whether r lies in one of the folders.
func holdsAny(folders []string, r string) bool {
	return slices.ContainsFunc(folders, func(f string) bool { return under(r, f) })
}

func holdsGuarded(n string, guarded []string) bool {
	for _, g := range guarded {
		if under(path.Clean(g), n) {
			return true
		}
	}
	return false
}

// ignored returns which of the folders dirs (below Top) the project's ignore rules name now.
func (s *Store) ignored(dirs []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(dirs) == 0 {
		return out, nil
	}
	var in strings.Builder
	for _, d := range dirs {
		in.WriteString("./" + d + "/\x00") // ./ so that a name with a leading ':' is not read as a pattern
	}
	b, _, err := s.command([]string{"GIT_DIR=" + s.file("repo"), "GIT_WORK_TREE=" + s.state.Top, "GIT_INDEX_FILE=" + s.file("none.index"), "GIT_LITERAL_PATHSPECS=0"},
		strings.NewReader(in.String()), "-c", "core.excludesFile="+s.file("rules"), "check-ignore", "--no-index", "-z", "--stdin")
	var ee *exec.ExitError
	if err != nil && !(errors.As(err, &ee) && ee.ExitCode() == 1) { // status 1: none is ignored
		return nil, err
	}
	for _, d := range split(b) {
		out[strings.TrimSuffix(strings.TrimPrefix(d, "./"), "/")] = true
	}
	return out, nil
}

// noteHeld says which folders are held, also those git no longer ignores, and which ignored ones are not.
func (s *Store) noteHeld(now *State) error {
	written, untouched := held.Paths(s.HeldDir())
	all := map[string]bool{}
	var dirs []string
	for _, p := range append(append([]string{}, written...), untouched...) {
		all[p+"/"] = true
		dirs = append(dirs, path.Join(s.state.Sub, p))
	}
	for i, p := range now.Ignored {
		if all[p] {
			now.Ignored[i] = ""
		}
	}
	if len(dirs) == 0 {
		return nil
	}
	if err := s.useProjectRules(); err != nil {
		return err
	}
	ign, err := s.ignored(dirs)
	if err != nil {
		return err
	}
	for i, d := range dirs {
		switch r := s.rel(d); {
		case !ign[d]:
			now.Notes = append(now.Notes, r+"/: held in the sandbox, but git NO LONGER ignores it")
		case i < len(written):
			now.Notes = append(now.Notes, r+"/: held in the sandbox, what was written there is not on the host (isolait allow write "+r+")")
		default:
			now.Notes = append(now.Notes, r+"/: ignored, nothing was written there in the sandbox")
		}
	}
	return nil
}
