package review

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/H3mul/isolait/internal/mounts"
	"golang.org/x/sys/unix"
)

// scan takes the project's state now. It starts from the index of base, so only files that changed are read, and
// leaves the new index and object list under name. first is set when there is no base: the project's own ignore rules and
// its list of tracked files are used then.
func (s *Store) scan(base State, name string, first bool) (State, error) {
	if err := s.prepare(); err != nil {
		return State{}, err
	}
	now := s.state
	now.GuardList = s.guard.Files
	now.Taken, now.Notes, now.Bad, now.Sessions = time.Now(), nil, nil, s.sessions()
	idx := s.file(name + ".index.new")
	os.Remove(idx)
	os.Remove(idx + ".lock") // left by a killed run; the record is locked
	if !first {
		b, err := os.ReadFile(s.file("reviewed.index"))
		if err != nil {
			return now, err
		}
		if err := os.WriteFile(idx, b, 0o600); err != nil {
			return now, err
		}
	}
	excl := s.file("rules")
	var std []string
	if first {
		if err := s.useProjectRules(); err != nil {
			return now, err
		}
		std = []string{"-c", "core.excludesFile=" + excl}
	} else if err := os.WriteFile(excl, []byte(base.Rules), 0o600); err != nil {
		return now, err
	}
	others := func(more ...string) ([]string, error) {
		args := append(append([]string{}, std...), "ls-files", "-z", "--others")
		if first {
			args = append(args, "--exclude-standard")
		} else {
			args = append(args, "--exclude-from="+excl)
		}
		out, warn, err := s.run(idx, nil, s.scoped(append(args, more...))...)
		for _, l := range strings.Split(strings.TrimSpace(warn), "\n") { // for example a directory that cannot be read
			if l != "" {
				now.Notes = append(now.Notes, l)
			}
		}
		return split(out), err
	}

	var paths []string
	if first {
		tracked, err := s.projectIndex(name, "ls-files", "-z")
		if err != nil {
			return now, err
		}
		paths = split(tracked) // also what is tracked although it is ignored
	} else {
		if err := s.forgetTimes(idx, base.Taken); err != nil {
			return now, err
		}
		out, _, err := s.run(idx, nil, "diff-files", "-z", "--name-only", "--ignore-submodules=all")
		if err != nil {
			return now, err
		}
		paths = split(out)
	}
	untracked, err := others()
	if err != nil {
		return now, err
	}
	paths = append(paths, untracked...)
	if err := s.index(idx, paths, &now); err != nil {
		return now, err
	}
	ignored, err := others("--ignored", "--directory")
	if err != nil {
		return now, err
	}
	for _, p := range ignored {
		if q := s.rel(p); q != "" {
			now.Ignored = append(now.Ignored, q)
		}
	}

	out, _, err := s.run(idx, nil, "write-tree", "--missing-ok")
	if err != nil {
		return now, err
	}
	now.Tree = strings.TrimSpace(string(out))
	if now.Rules, err = s.rules(idx); err != nil {
		return now, err
	}
	if now.Guard, err = s.guardFiles(&now); err != nil {
		return now, err
	}
	objects := map[string]string{}
	if now.Own {
		if out, err := s.projectIndex(name, "write-tree", "--missing-ok"); err == nil {
			now.Staged = strings.TrimSpace(string(out))
		} else {
			now.Notes = append(now.Notes, "what is staged was not compared: "+err.Error())
		}
		now.Refs, now.NoRefs = s.refs()
		objects = s.objectFiles()
		if !first {
			bad, notes := s.checkObjects(s.loadObjects("reviewed"), objects)
			now.Bad, now.Notes = bad, append(now.Notes, notes...)
		}
	}
	if err := s.saveObjects(name, objects); err != nil {
		return now, err
	}
	if err := s.noteHeld(&now); err != nil {
		return now, err
	}
	now.Notes = compact(now.Notes)
	return now, os.Rename(idx, s.file(name+".index"))
}

// forgetTimes makes git read every file again that may have changed since the scan at taken. Git alone compares sizes and
// whole seconds, so it misses an edit in the second of the scan; the inode change time cannot be set back.
func (s *Store) forgetTimes(idx string, taken time.Time) error {
	out, _, err := s.run(idx, nil, "ls-files", "-s", "-z")
	if err != nil {
		return err
	}
	entries := split(out)
	recent := make([]bool, len(entries))
	var wg sync.WaitGroup
	for n, i := runtime.NumCPU(), 0; i < n; i++ {
		wg.Go(func() {
			for j := i; j < len(entries); j += n {
				_, p, _ := strings.Cut(entries[j], "\t")
				var st unix.Stat_t
				recent[j] = unix.Lstat(filepath.Join(s.state.Top, p), &st) == nil && st.Ctim.Sec >= taken.Unix()-2 // file systems round
			}
		})
	}
	wg.Wait()
	var in bytes.Buffer
	for j, e := range entries {
		if recent[j] {
			in.WriteString(e + "\x00") // an entry made from this line has no times
		}
	}
	if in.Len() == 0 {
		return nil
	}
	_, _, err = s.run(idx, &in, "update-index", "-z", "--index-info")
	return err
}

// scoped limits a git command to the project when it is a part of the working tree.
func (s *Store) scoped(args []string) []string {
	if s.state.Sub == "" {
		return args
	}
	return append(args, "--", s.state.Sub)
}

// rel turns a path below Top into one below the project; "" when it is not.
func (s *Store) rel(p string) string {
	if s.state.Sub == "" {
		return p
	}
	r, ok := strings.CutPrefix(p, s.state.Sub+"/")
	if !ok {
		return ""
	}
	return r
}

// projectIndex runs a git command on a copy of the project's own index.
func (s *Store) projectIndex(name string, args ...string) ([]byte, error) {
	b, err := readFile(filepath.Join(s.state.GitDir, "index"), 1<<30)
	if errors.Is(err, os.ErrNotExist) {
		b, err = nil, nil
	}
	if err != nil {
		return nil, err
	}
	tmp := s.file(name + ".project-index")
	defer os.Remove(tmp)
	os.Remove(tmp + ".lock")
	os.Remove(tmp)
	if b != nil {
		if err := os.WriteFile(tmp, b, 0o600); err != nil {
			return nil, err
		}
	}
	if args[0] == "ls-files" {
		args = s.scoped(args)
	}
	out, _, err := s.run(tmp, nil, args...)
	return out, err
}

// index brings the entries of paths in the index idx up to date with the files.
func (s *Store) index(idx string, paths []string, now *State) error {
	top, err := unix.Open(s.state.Top, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(top)
	var info, small bytes.Buffer
	var big []string
	mode := map[string]string{}
	remove := func(p string) { fmt.Fprintf(&info, "0 %s\t%s\x00", strings.Repeat("0", len(s.emptyBlob())), p) }
	seen := map[string]bool{}
	for _, p := range paths {
		if seen[p] {
			continue
		}
		seen[p] = true
		if dir, ok := strings.CutSuffix(p, "/"); ok {
			now.Nested = append(now.Nested, s.rel(dir+"/"))
			continue
		}
		if gitNamed(p) {
			now.Notes = append(now.Notes, s.rel(p)+": git cannot record a path with this name")
			continue
		}
		// no symlink on the way: a directory replaced by a link takes the files below it along
		fd, err := mounts.OpenIn(top, p, unix.O_PATH|unix.O_NOFOLLOW)
		if s.content && (errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM)) {
			now.Notes = append(now.Notes, s.rel(p)+" cannot be read")
			continue
		}
		if err != nil {
			remove(p)
			continue
		}
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		unix.Close(fd)
		switch {
		case err != nil:
			return err
		case st.Mode&unix.S_IFMT == unix.S_IFLNK:
			small.WriteString(p + "\x00")
			continue
		case st.Mode&unix.S_IFMT != unix.S_IFREG:
			remove(p)
			continue
		}
		if fd, err = mounts.OpenIn(top, p, unix.O_RDONLY|unix.O_NONBLOCK); err != nil {
			now.Notes = append(now.Notes, s.rel(p)+" cannot be read")
			continue
		}
		unix.Close(fd)
		if st.Size <= maxStored || s.content {
			small.WriteString(p + "\x00")
			continue
		}
		big = append(big, p)
		mode[p] = "100644"
		if st.Mode&0o100 != 0 {
			mode[p] = "100755"
		}
	}
	hashed := len(big) > 0
	// a big file is stored only when the project has it, which costs nothing; otherwise its hash is enough
	for len(big) > 0 {
		n := min(len(big), 200)
		out, err := s.out(nil, append([]string{"hash-object", "--no-filters", "--"}, big[:n]...)...)
		if err != nil {
			return err
		}
		for i, id := range strings.Fields(string(out)) {
			fmt.Fprintf(&info, "%s %s\t%s\x00", mode[big[i]], id, big[i])
		}
		big = big[n:]
	}
	if info.Len() > 0 {
		if _, _, err := s.run(idx, &info, "update-index", "-z", "--replace", "--index-info"); err != nil {
			return err
		}
	}
	if small.Len() > 0 {
		if _, _, err := s.run(idx, &small, "update-index", "-z", "--add", "--remove", "--replace", "--stdin"); err != nil {
			return err
		}
	}
	if hashed {
		s.run(idx, nil, "update-index", "-q", "--refresh") // gives the entries made from a hash their times
	}
	return nil
}

// gitNamed reports whether a component of p is .git in another spelling, which git refuses to record.
func gitNamed(p string) bool {
	for _, c := range strings.Split(p, "/") {
		if strings.EqualFold(c, ".git") {
			return true
		}
	}
	return false
}

// useProjectRules prepares the first look at the project: the user's own ignore file and the repository's private one.
func (s *Store) useProjectRules() error {
	if err := os.WriteFile(s.file("rules"), s.userRules(), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.file("repo"), "info", "exclude"), s.privateRules(), 0o600)
}

func (s *Store) privateRules() []byte {
	b, _ := readSmall(filepath.Join(s.state.CommonDir, "info", "exclude"))
	return append(b, '\n')
}

// userRules returns the user's own ignore file, which lies outside the sandbox.
func (s *Store) userRules() []byte {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	conf := os.Getenv("XDG_CONFIG_HOME")
	if conf == "" {
		conf = filepath.Join(home, ".config")
	}
	file := filepath.Join(conf, "git", "ignore")
	for _, c := range []string{filepath.Join(conf, "git", "config"), filepath.Join(home, ".gitconfig")} { // the later one wins
		out, _, err := s.command([]string{"GIT_DIR=/nonexistent", "HOME=" + home}, nil, "config", "--file", c, "--includes", "--type=path", "--get", "core.excludesFile")
		if p := strings.TrimSuffix(string(out), "\n"); err == nil && p != "" {
			file = p
		}
	}
	b, _ := os.ReadFile(file)
	return append(b, '\n')
}

// rules writes every ignore file of the state in idx as one list of patterns relative to Top. The next comparison judges
// new files by this list and not by what the ignore files say then.
func (s *Store) rules(idx string) (string, error) {
	var b strings.Builder
	b.Write(s.userRules())
	b.Write(s.privateRules())
	for _, d := range append([]string{""}, mounts.Parents(s.state.Sub+"/x")...) { // above the project the agent cannot write
		if s.state.Sub == "" || d == s.state.Sub {
			break
		}
		if c, err := readSmall(filepath.Join(s.state.Top, d, ".gitignore")); err == nil {
			b.WriteString(prefixRules(d, string(c)))
		}
	}
	out, _, err := s.run(idx, nil, "ls-files", "-s", "-z")
	if err != nil {
		return "", err
	}
	var files []string
	id := map[string]string{}
	for _, e := range split(out) {
		meta, p, _ := strings.Cut(e, "\t")
		if f := strings.Fields(meta); path.Base(p) == ".gitignore" && strings.HasPrefix(meta, "100") {
			files = append(files, p)
			id[p] = f[1]
		}
	}
	sort.Slice(files, func(i, j int) bool { // the deeper file wins, so it comes later
		if a, b := strings.Count(files[i], "/"), strings.Count(files[j], "/"); a != b {
			return a < b
		}
		return files[i] < files[j]
	})
	for _, f := range files {
		c, err := s.out(nil, "cat-file", "blob", id[f])
		if err != nil {
			continue // too big to be stored: its rules hide nothing then
		}
		dir := path.Dir(f)
		if dir == "." {
			dir = ""
		}
		b.WriteString(prefixRules(dir, string(c)))
	}
	return b.String(), nil
}

// prefixRules rewrites the patterns of dir/.gitignore so that they mean the same in a list for the root.
func prefixRules(dir, text string) string {
	if dir == "" {
		return text + "\n"
	}
	var esc strings.Builder
	for _, r := range dir {
		if strings.ContainsRune(`*?[]\`, r) {
			esc.WriteByte('\\')
		}
		esc.WriteRune(r)
	}
	var b strings.Builder
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSuffix(l, "\r")
		if strings.TrimSpace(l) == "" || l[0] == '#' {
			continue
		}
		neg := ""
		if l[0] == '!' {
			neg, l = "!", l[1:]
		}
		body := strings.TrimRight(l, " ")
		if i := strings.Index(body, "/"); i >= 0 && i < len(body)-1 { // a slash before the end: anchored to dir
			l = strings.TrimPrefix(l, "/")
		} else {
			l = "**/" + l
		}
		b.WriteString(neg + "/" + esc.String() + "/" + l + "\n")
	}
	return b.String()
}

// guardFiles records the files that tools outside the sandbox run or obey, whether or not git shows them, and what else
// in .git changes how git reads the repository.
func (s *Store) guardFiles(now *State) (map[string]string, error) {
	out := map[string]string{}
	root, err := unix.Open(s.project, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)
	list := s.guard.Candidates(root, s.project)
	if fi, err := os.Lstat(filepath.Join(s.project, ".git")); err == nil && fi.IsDir() {
		list = append(list, ".git/commondir", ".git/gitdir", ".git/info", ".git/objects/info/alternates", ".git/shallow")
	}
	var small, big []string
	add := func(p string, fi fs.FileInfo) {
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			t, _ := os.Readlink(filepath.Join(s.project, p))
			out[p] = "symlink " + t
		case !fi.Mode().IsRegular():
			out[p] = "special " + fi.Mode().Type().String()
		default:
			out[p] = "100644"
			if fi.Mode()&0o100 != 0 {
				out[p] = "100755"
			}
			if f, err := os.OpenFile(filepath.Join(s.project, p), os.O_RDONLY|unix.O_NONBLOCK, 0); err != nil {
				out[p] = "unreadable"
				now.Notes = append(now.Notes, p+" cannot be read")
			} else if f.Close(); fi.Size() > maxStored {
				big = append(big, p)
			} else {
				small = append(small, p)
			}
		}
	}
	for _, c := range list {
		c = path.Clean(c)
		if fd, err := mounts.OpenIn(root, c, unix.O_PATH|unix.O_NOFOLLOW); err != nil {
			continue // absent, or behind a link that is itself in the list or in the files
		} else {
			unix.Close(fd)
		}
		filepath.WalkDir(filepath.Join(s.project, c), func(p string, d fs.DirEntry, err error) error {
			rel, _ := filepath.Rel(s.project, p)
			if err != nil {
				now.Notes = append(now.Notes, rel+" cannot be read")
				return nil
			}
			if fi, err := d.Info(); err == nil && !d.IsDir() && out[rel] == "" {
				add(rel, fi)
			}
			return nil
		})
	}
	for i, files := range [][]string{small, big} {
		args := []string{"hash-object", "--no-filters"}
		if i == 0 {
			args = append(args, "-w")
		}
		for len(files) > 0 {
			n := min(len(files), 200)
			full := make([]string, n)
			for j, f := range files[:n] {
				full[j] = filepath.Join(s.project, f)
			}
			b, err := s.out(nil, append(append(args, "--"), full...)...)
			if err != nil {
				return nil, err
			}
			for j, id := range strings.Fields(string(b)) {
				out[files[j]] += " " + id
			}
			files = files[n:]
		}
	}
	return out, nil
}

func split(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")
}

func compact(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range s {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
