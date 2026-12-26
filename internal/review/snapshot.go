package review

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/H3mul/isolait/internal/mounts"
)

// Snapshots are a way back when an agent deletes work. They hold content, because they must survive the loss of the
// project's .git: the current files, and the commits that no remote has. They live in a second repository of isolait's
// own, which is worked on like the record: git never runs with the project's settings.

// keepSnapshots is how many are kept.
const keepSnapshots = 10

const snapRefs = "refs/snapshots/"

var snapID = regexp.MustCompile(`^\d{8}-\d{6}(-\d+)?$`)

// Snapshot is one saved state.
type Snapshot struct {
	ID       string            `json:"-"`
	Tree     string            `json:"-"` // the files
	Taken    time.Time         `json:"taken"`
	Commit   string            `json:"commit,omitempty"` // the commit HEAD led to
	Head     string            `json:"head"`             // as in .git/HEAD: a branch ("ref: ...") or a commit
	Branches map[string]string `json:"branches"`         // every local branch; those a remote has are not saved, only named here
	Stash    string            `json:"stash,omitempty"`
	Remotes  map[string]string `json:"remotes,omitempty"`
	Sub      string            `json:"sub,omitempty"` // the project within its repository
	Whole    bool              `json:"whole"`         // no remote has the history, so all of it is in
}

// Saved says what Save did.
type Saved struct {
	First, Same bool     // the first one of the project; nothing changed since the last one, so none was added
	NoRemote    bool     // no remote has the history, so all of it was saved
	Size, Added uint64   // bytes the snapshots of the project take, and how many this one added
	Largest     []string // the largest files that are new or changed
	NotSaved    []string // repositories inside the project
	Notes       []string
}

// OpenSnapshots returns the store of the project's snapshots; nothing is created yet.
func OpenSnapshots(stateDir, id, project string, guard mounts.Guard) (*Store, error) {
	s, err := Open(stateDir, id, project, guard)
	if err == nil {
		s.dir, s.content = filepath.Join(filepath.Dir(s.dir), "snapshots"), true
	}
	return s, err
}

// Within limits everything the store does from now on to the time of ctx.
func (s *Store) Within(ctx context.Context) { s.ctx = ctx }

// GitData is the size of what git stores for the project, without a look at files that git ignores or does not track.
func (s *Store) GitData() (uint64, error) {
	if err := s.locate(); err != nil {
		return 0, s.stopped(err)
	}
	return dirSize(filepath.Join(s.state.CommonDir, "objects")), nil
}

func dirSize(dir string) (n uint64) {
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				n += uint64(fi.Size())
			}
		}
		return nil
	})
	return n
}

// Save makes a snapshot. It stops when ctx ends; what was saved until then is not a snapshot, but makes the next faster.
func (s *Store) Save(ctx context.Context) (r Saved, err error) {
	s.ctx = ctx
	if err := s.locate(); err != nil {
		return r, s.stopped(err)
	}
	unlock, err := s.lock()
	if err != nil {
		return r, err
	}
	defer unlock()
	if err := s.prepare(); err != nil {
		return r, s.stopped(err)
	}
	for _, p := range []string{"repo/objects/pack/tmp_*", "*.lock", "repo/*.lock"} { // left by a killed run; the store is locked
		left, _ := filepath.Glob(s.file(p))
		for _, f := range left {
			os.Remove(f)
		}
	}
	old, err := s.Snapshots()
	if err != nil {
		return r, s.stopped(err)
	}
	before := dirSize(s.file("repo"))
	now := Snapshot{Taken: time.Now().UTC().Truncate(time.Second), Sub: s.state.Sub, Remotes: s.remoteURLs(), Branches: map[string]string{}}
	saved, err := s.saveCommits(&now, &r)
	if ctx.Err() != nil {
		return r, s.stopped(err)
	}
	if err != nil { // a damaged repository: its files are worth saving all the more
		r.Notes = append(r.Notes, "commits were not saved: "+err.Error())
	}
	if err := s.saveFiles(&now, &r); err != nil {
		return r, s.stopped(err)
	}
	r.First = len(old) == 0
	if !r.First && same(old[0], now) {
		r.Same, r.Size = true, before
		return r, nil
	}
	now.ID = now.Taken.Format("20060102-150405")
	for i, base := 2, now.ID; exists(old, now.ID); i++ {
		now.ID = fmt.Sprintf("%s-%d", base, i)
	}
	about, err := json.Marshal(now)
	if err != nil {
		return r, err
	}
	who := []string{"GIT_AUTHOR_NAME=isolait", "GIT_AUTHOR_EMAIL=isolait", "GIT_COMMITTER_NAME=isolait", "GIT_COMMITTER_EMAIL=isolait", "GIT_DIR=" + s.file("repo")}
	out, _, err := s.command(who, bytes.NewReader(about), "commit-tree", now.Tree)
	if err != nil {
		return r, s.stopped(err)
	}
	var refs strings.Builder
	create := func(name, id string) { fmt.Fprintf(&refs, "create %s%s/%s %s\n", snapRefs, now.ID, name, id) }
	create("files", strings.TrimSpace(string(out)))
	for _, id := range saved { // named by commit: a branch may have a name that git refuses
		create("c/"+id, id)
	}
	if len(old) >= keepSnapshots {
		for _, o := range old[keepSnapshots-1:] {
			b, err := s.bare(nil, "for-each-ref", "--format=delete %(refname)", snapRefs+o.ID+"/")
			if err != nil {
				return r, s.stopped(err)
			}
			refs.Write(b)
		}
	}
	if _, err := s.bare(strings.NewReader(refs.String()), "update-ref", "--stdin"); err != nil {
		return r, s.stopped(err)
	}
	if after := dirSize(s.file("repo")); after > before {
		r.Added = after - before
	}
	// git decides whether there is enough to clean up; the snapshot is made, so a failure here is no failure
	s.bare(nil, "-c", "gc.auto=2000", "-c", "gc.autoPackLimit=20", "-c", "gc.autoDetach=false", "-c", "gc.pruneExpire=now", "gc", "--auto", "--quiet")
	r.Size = dirSize(s.file("repo"))
	return r, nil
}

// stopped names the reason when it was the time limit or the user, and not git.
func (s *Store) stopped(err error) error {
	if s.ctx == nil {
		return err
	}
	switch c := s.ctx.Err(); {
	case errors.Is(c, context.DeadlineExceeded):
		return errors.New("it took too long")
	case c != nil:
		return errors.New("it was interrupted")
	}
	return err
}

func exists(l []Snapshot, id string) bool {
	for _, x := range l {
		if x.ID == id {
			return true
		}
	}
	return false
}

func same(a, b Snapshot) bool {
	a.ID, a.Taken = b.ID, b.Taken
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return a.Tree == b.Tree && bytes.Equal(x, y)
}

func (s *Store) remoteURLs() map[string]string {
	out, _, _ := s.plain(nil, "config", "--file", filepath.Join(s.state.CommonDir, "config"), "-z", "--get-regexp", `^remote\..*\.url$`)
	m := map[string]string{}
	for _, e := range split(out) {
		if k, v, ok := strings.Cut(e, "\n"); ok {
			m[strings.TrimSuffix(strings.TrimPrefix(k, "remote."), ".url")] = v
		}
	}
	return m
}

// saveCommits copies what no remote-tracking branch contains, and HEAD and the stash in any case, each commit with all its files. It
// returns the commits to keep.
func (s *Store) saveCommits(now *Snapshot, r *Saved) ([]string, error) {
	refs, why := s.refs()
	if why != "" {
		return nil, errors.New(strings.ReplaceAll(why, "compared", "read"))
	}
	id := func(v string) string {
		for i := 0; i < 5; i++ { // a branch may name another one
			n, ok := strings.CutPrefix(v, "ref: ")
			if !ok {
				break
			}
			v = refs[n]
		}
		if len(v) != len(s.emptyBlob()) || strings.Trim(v, "0123456789abcdef") != "" {
			return ""
		}
		return v
	}
	now.Head, now.Stash = refs["HEAD"], id(refs["refs/stash"])
	head := id(now.Head)
	now.Commit = head
	tips := map[string]bool{}
	if now.Stash != "" {
		tips[now.Stash] = true
	}
	var in strings.Builder
	r.NoRemote = true
	for name, v := range refs {
		c := id(v)
		if b, ok := strings.CutPrefix(name, "refs/heads/"); ok && c != "" {
			now.Branches[b] = c
			tips[c] = true
		} else if strings.HasPrefix(name, "refs/remotes/") && c != "" {
			r.NoRemote = false
			in.WriteString("^" + c + "\n")
		}
	}
	for c := range tips {
		in.WriteString(c + "\n")
	}
	now.Whole = r.NoRemote
	if head == "" && len(tips) == 0 {
		return nil, nil // nothing was ever committed
	}
	if head != "" {
		in.WriteString(head + "\n")
	}

	// the project's objects, and where its history ends if it is a shallow clone, are lent to single commands
	shallow, _ := readFile(filepath.Join(s.state.CommonDir, "shallow"), 64<<20)
	if err := os.WriteFile(s.file("source-shallow"), shallow, 0o600); err != nil {
		return nil, err
	}
	objects := filepath.Join(s.state.CommonDir, "objects")
	if strings.ContainsAny(objects, ":\"\\") {
		objects = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(objects) + `"`
	}
	lent := []string{"GIT_DIR=" + s.file("repo"), "GIT_ALTERNATE_OBJECT_DIRECTORIES=" + objects, "GIT_SHALLOW_FILE=" + s.file("source-shallow")}

	out, _, err := s.command(lent, strings.NewReader(in.String()), "rev-list", "--ignore-missing", "--parents", "--stdin")
	if err != nil {
		return nil, err
	}
	parents := map[string][]string{}
	var ids []string
	add := func(b []byte) {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) > 0 && parents[f[0]] == nil {
				parents[f[0]] = f[1:]
				ids = append(ids, f[0])
			}
		}
	}
	add(out)
	var always []string // also when a remote has them: HEAD, and a stash with its parents, which git needs to apply it
	if head != "" {
		always = append(always, head)
	}
	if now.Stash != "" {
		always = append(always, now.Stash, now.Stash+"^@")
	}
	if len(always) > 0 {
		if out, _, err = s.command(lent, nil, append([]string{"rev-list", "--no-walk", "--parents"}, always...)...); err != nil {
			return nil, err
		}
		add(out)
	}
	if err := s.copyObjects(lent, ids); err != nil {
		return nil, err
	}

	// where the saved history ends, git must not look for more
	var up []string
	for _, c := range ids {
		up = append(up, parents[c]...)
	}
	have, err := s.stored(up)
	if err != nil {
		return nil, err
	}
	ends := map[string]bool{}
	b, _ := os.ReadFile(s.file("repo/shallow"))
	for _, c := range strings.Fields(string(b)) {
		ends[c] = true
	}
	cut := map[string]bool{}
	for _, c := range strings.Fields(string(shallow)) {
		cut[c] = true
	}
	for _, c := range ids {
		ends[c] = cut[c]
		for _, q := range parents[c] {
			ends[c] = ends[c] || !have[q]
		}
	}
	var list []string
	for c, end := range ends {
		if end {
			list = append(list, c+"\n")
		}
	}
	sort.Strings(list)
	if len(list) == 0 {
		os.Remove(s.file("repo/shallow"))
	} else if err := os.WriteFile(s.file("shallow.new"), []byte(strings.Join(list, "")), 0o600); err != nil {
		return nil, err
	} else if err := os.Rename(s.file("shallow.new"), s.file("repo/shallow")); err != nil {
		return nil, err
	}

	if head != "" {
		tips[head] = true
	}
	var keep []string
	for c := range tips {
		if _, ok := parents[c]; ok {
			keep = append(keep, c)
		}
	}
	return keep, nil
}

// stored tells which objects the snapshots hold.
func (s *Store) stored(ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	b, err := s.bare(strings.NewReader(strings.Join(ids, "\n")+"\n"), "cat-file", "--batch-check=%(objectname)")
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" && !strings.HasSuffix(l, " missing") {
			out[l] = true
		}
	}
	return out, err
}

// copyObjects copies the commits ids with their files, but not their parents. The receiving git computes every name from
// the content, so an object that was tampered with does not get in.
func (s *Store) copyObjects(lent, commits []string) error {
	missing := func(ids []string) ([]string, error) {
		have, err := s.stored(ids)
		var out []string
		for _, i := range ids {
			if !have[i] {
				out = append(out, i)
			}
		}
		return out, err
	}
	commits, err := missing(commits)
	if err != nil || len(commits) == 0 {
		return err
	}
	b, _, err := s.command(lent, strings.NewReader(strings.Join(commits, "\n")+"\n"), "rev-list", "--objects", "--no-object-names", "--no-walk=unsorted", "--stdin")
	if err != nil {
		return err
	}
	ids, err := missing(strings.Fields(string(b)))
	if err != nil {
		return err
	}
	from, fromErr := s.git1(lent, strings.NewReader(strings.Join(ids, "\n")+"\n"), "pack-objects", "--stdout", "-q", "--delta-base-offset")
	pipe, err := from.StdoutPipe()
	if err != nil {
		return err
	}
	to, toErr := s.git1([]string{"GIT_DIR=" + s.file("repo")}, pipe, "index-pack", "--stdin")
	if err := from.Start(); err != nil {
		return err
	}
	err = to.Run()
	pipe.Close() // the sender must not wait for a receiver that gave up
	if e := from.Wait(); e != nil && fromErr.Len() > 0 {
		return failed("pack-objects", e, fromErr)
	}
	if err != nil {
		return failed("index-pack", err, toErr)
	}
	return nil
}

// saveFiles brings the index of the snapshots up to date with the project's files, stores what is new and names the tree.
func (s *Store) saveFiles(now *Snapshot, r *Saved) error {
	if err := s.useProjectRules(); err != nil {
		return err
	}
	idx := s.file("index")
	list := func(args ...string) ([]string, error) {
		out, warn, err := s.run(idx, nil, s.scoped(append([]string{"-c", "core.excludesFile=" + s.file("rules"), "ls-files", "-z"}, args...))...)
		for _, l := range strings.Split(strings.TrimSpace(warn), "\n") {
			if l != "" {
				r.Notes = append(r.Notes, l)
			}
		}
		return split(out), err
	}
	b, err := s.projectIndex("files", "ls-files", "-z")
	if err != nil {
		return err
	}
	tracked := map[string]bool{}
	for _, p := range split(b) {
		tracked[p] = true
	}
	mine, err := list()
	if err != nil {
		return err
	}
	paths, err := list("--others", "--exclude-standard")
	if err != nil {
		return err
	}
	for _, p := range mine {
		delete(tracked, p)
	}
	for p := range tracked { // also what is tracked although it is ignored
		paths = append(paths, p)
	}
	b, _, err = s.run(idx, nil, "diff-files", "-z", "--name-only", "--ignore-submodules=all")
	if err != nil {
		return err
	}
	paths = append(paths, split(b)...)

	size := map[string]int64{}
	var files []string
	for _, p := range paths {
		if fi, err := os.Lstat(filepath.Join(s.state.Top, p)); err == nil && fi.Mode().IsRegular() {
			size[p] = fi.Size()
			files = append(files, p)
		}
	}
	sort.SliceStable(files, func(i, j int) bool { return size[files[i]] > size[files[j]] })
	r.Largest = files[:min(3, len(files))]

	st := s.state
	if err := s.index(idx, paths, &st); err != nil {
		return err
	}
	if ignored, err := list("--cached", "--ignored", "--exclude-standard"); err != nil { // saved once, ignored since
		return err
	} else if len(ignored) > 0 {
		b, err := s.projectIndex("files", "ls-files", "-z")
		if err != nil {
			return err
		}
		keep := map[string]bool{}
		for _, p := range split(b) {
			keep[p] = true
		}
		var in strings.Builder
		for _, p := range ignored {
			if !keep[p] {
				in.WriteString(p + "\x00")
			}
		}
		if _, _, err := s.run(idx, strings.NewReader(in.String()), "update-index", "-z", "--force-remove", "--stdin"); err != nil {
			return err
		}
	}
	r.NotSaved, r.Notes = st.Nested, append(r.Notes, st.Notes...)
	b, _, err = s.run(idx, nil, "write-tree")
	now.Tree = strings.TrimSpace(string(b))
	return err
}

// Snapshots lists what there is, the newest first.
func (s *Store) Snapshots() ([]Snapshot, error) {
	if _, err := os.Stat(s.file("repo/ready")); err != nil {
		return nil, nil
	}
	b, err := s.bare(nil, "for-each-ref", "--format=%(refname) %(tree) %(contents:subject)", snapRefs+"*/files")
	if err != nil {
		return nil, err
	}
	var l []Snapshot
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.SplitN(line, " ", 3)
		if len(f) != 3 {
			continue
		}
		x := Snapshot{}
		if err := json.Unmarshal([]byte(f[2]), &x); err != nil {
			return nil, fmt.Errorf("the snapshots cannot be read: %w", err)
		}
		x.ID, x.Tree = strings.TrimSuffix(strings.TrimPrefix(f[0], snapRefs), "/files"), f[1]
		l = append(l, x)
	}
	sort.Slice(l, func(i, j int) bool {
		if !l[i].Taken.Equal(l[j].Taken) {
			return l[i].Taken.After(l[j].Taken)
		}
		return len(l[i].ID) > len(l[j].ID) || len(l[i].ID) == len(l[j].ID) && l[i].ID > l[j].ID
	})
	return l, nil
}

// Restore writes the snapshot id into dir, which must not exist, as a repository with the saved commits and the files as
// they were. It returns the branches that only the remote has, and what
// could not be named as it was.
func (s *Store) Restore(id, dir string) (remote, notes []string, err error) {
	if !snapID.MatchString(id) {
		return nil, nil, fmt.Errorf("%q is not the name of a snapshot", id)
	}
	l, err := s.Snapshots()
	if err != nil {
		return nil, nil, err
	}
	var x Snapshot
	for _, c := range l {
		if c.ID == id {
			x = c
		}
	}
	if x.ID == "" {
		return nil, nil, fmt.Errorf("there is no snapshot %s", id)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dir) // made a moment ago
		}
	}()
	repo := filepath.Join(dir, ".git")
	tmp := filepath.Join(repo, "isolait.index")
	git := func(index string, args ...string) (string, error) {
		env := []string{"GIT_DIR=" + repo, "GIT_WORK_TREE=" + dir}
		if index != "" {
			env = append(env, "GIT_INDEX_FILE="+index)
		}
		s.state.Top = dir // where the command runs
		out, _, err := s.command(env, nil, args...)
		return strings.TrimSpace(string(out)), err
	}
	format, err := s.bare(nil, "rev-parse", "--show-object-format")
	if err != nil {
		return nil, nil, err
	}
	run := func(index string, args ...string) {
		if err == nil {
			_, err = git(index, args...)
		}
	}
	run("", "init", "-q", "--template=", "--initial-branch=isolait-restore", "--object-format="+strings.TrimSpace(string(format)), dir)
	if err == nil {
		if err = os.MkdirAll(filepath.Join(repo, "info"), 0o755); err == nil {
			err = os.WriteFile(filepath.Join(repo, "info/attributes"), []byte(attributes), 0o644) // the bytes as they were saved
		}
	}
	run("", "fetch", "-q", "--no-tags", "--no-write-fetch-head", "--update-shallow", s.file("repo"), "+"+snapRefs+id+"/c/*:refs/isolait/*", "+"+snapRefs+id+"/files:refs/isolait/files")
	if err != nil {
		return nil, nil, err
	}
	// the names come from the project, and git may refuse one: that must not cost the user the rest
	kept := map[string]bool{}
	name := func(what, commit string, args ...string) {
		if err != nil {
			return
		}
		if _, e := git("", args...); e != nil {
			notes = append(notes, fmt.Sprintf("%s could not be set", what))
			if commit != "" {
				kept[commit] = true
				notes[len(notes)-1] += "; its commit is at refs/isolait/" + commit
			}
		}
	}
	for b, c := range x.Branches {
		if _, e := git("", "cat-file", "-e", c+"^{commit}"); e != nil {
			remote = append(remote, b)
			continue
		}
		name("the branch "+b, c, "update-ref", "refs/heads/"+b, c)
	}
	sort.Strings(remote)
	if x.Stash != "" {
		name("the stash", x.Stash, "-c", "user.name=isolait", "-c", "user.email=isolait", "stash", "store", "-m", "from the snapshot", x.Stash)
	}
	if b, ok := strings.CutPrefix(x.Head, "ref: "); ok {
		name("HEAD", x.Commit, "symbolic-ref", "HEAD", b)
	} else if x.Commit != "" {
		name("HEAD", x.Commit, "update-ref", "--no-deref", "HEAD", x.Commit)
	}
	for n, url := range x.Remotes {
		name("the remote "+n, "", "config", "remote."+n+".url", url)
		name("the remote "+n, "", "config", "remote."+n+".fetch", "+refs/heads/*:refs/remotes/"+n+"/*")
	}
	if x.Sub == "" || x.Commit == "" {
		run(tmp, "read-tree", x.Tree)
	} else if err == nil { // the rest of the repository, which was not the agent's to change, as in HEAD
		err = s.mixIndex(tmp, x)
	}
	run(tmp, "checkout-index", "-a", "-q")
	if x.Commit != "" {
		run("", "read-tree", x.Commit)
		if err == nil {
			git("", "update-index", "-q", "--refresh") // answers with an error when a file differs, which is the point
		}
	}
	refs := ""
	if err == nil {
		refs, err = git("", "for-each-ref", "--format=%(refname)", "refs/isolait/")
	}
	for _, r := range strings.Fields(refs) {
		if !kept[strings.TrimPrefix(r, "refs/isolait/")] {
			run("", "update-ref", "-d", r)
		}
	}
	if err == nil {
		os.Remove(tmp)
		err = os.Remove(filepath.Join(repo, "info/attributes"))
	}
	return remote, notes, err
}

// mixIndex fills the index idx with HEAD, and with the snapshot instead of HEAD below the project. The files are then
// written once, into an empty directory: nothing is deleted there, where a link in HEAD could lead out of it.
func (s *Store) mixIndex(idx string, x Snapshot) error {
	env := []string{"GIT_DIR=" + s.file("repo"), "GIT_INDEX_FILE=" + idx}
	if _, _, err := s.command(env, nil, "read-tree", x.Commit); err != nil {
		return err
	}
	listed, _, err := s.command(env, nil, "ls-files", "-z")
	if err != nil {
		return err
	}
	var in bytes.Buffer
	for _, p := range split(listed) {
		if p == x.Sub || strings.HasPrefix(p, x.Sub+"/") {
			fmt.Fprintf(&in, "0 %s\t%s\x00", strings.Repeat("0", len(x.Commit)), p)
		}
	}
	saved, _, err := s.command(env, nil, "ls-tree", "-r", "-z", x.Tree)
	if err != nil {
		return err
	}
	in.Write(saved)
	_, _, err = s.command(env, &in, "update-index", "-z", "--add", "--replace", "--index-info")
	return err
}

// git1 prepares one git command as command does, for a pipe between two of them.
func (s *Store) git1(env []string, stdin io.Reader, args ...string) (*exec.Cmd, *bytes.Buffer) {
	cmd := s.prepared(env, args...)
	var errb bytes.Buffer
	cmd.Stdin, cmd.Stderr = stdin, &errb
	return cmd, &errb
}

func failed(name string, err error, stderr *bytes.Buffer) error {
	if m := strings.TrimSpace(stderr.String()); m != "" {
		return fmt.Errorf("git %s: %s", name, m)
	}
	return fmt.Errorf("git %s: %w", name, err)
}

// ownGroup lets the end of ctx stop git and everything git started; a Ctrl-C in the terminal reaches only isolait.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
}

// bare runs git on the snapshots alone: the project may be gone.
func (s *Store) bare(stdin io.Reader, args ...string) ([]byte, error) {
	b, _, err := s.command([]string{"GIT_DIR=" + s.file("repo")}, stdin, args...)
	return b, err
}
