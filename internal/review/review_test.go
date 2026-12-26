package review

import (
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/mounts"
)

type proj struct {
	t     *testing.T
	dir   string
	state string
	home  string
}

func newProj(t *testing.T) *proj {
	t.Helper()
	root := t.TempDir()
	p := &proj{t: t, dir: filepath.Join(root, "proj"), state: filepath.Join(root, "state"), home: filepath.Join(root, "home")}
	os.MkdirAll(p.dir, 0o755)
	os.MkdirAll(p.home, 0o755)
	t.Setenv("HOME", p.home)
	t.Setenv("XDG_CONFIG_HOME", "")
	return p
}

func repo(t *testing.T) *proj {
	p := newProj(t)
	p.git("init", "-q", "-b", "main")
	p.write("a.txt", "one\n")
	p.write("src/b.txt", "b\n")
	p.write(".gitignore", "node_modules/\n.env\n")
	p.git("add", ".")
	p.git("commit", "-qm", "first")
	return p
}

func (p *proj) write(name, content string) {
	p.t.Helper()
	f := filepath.Join(p.dir, name)
	os.MkdirAll(filepath.Dir(f), 0o755)
	if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
		p.t.Fatal(err)
	}
}

func (p *proj) gitIn(dir string, args ...string) string {
	p.t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "protocol.file.allow=always"}, args...)...)
	cmd.Dir, cmd.Env = dir, []string{"PATH=" + os.Getenv("PATH"), "HOME=" + p.home}
	out, err := cmd.CombinedOutput()
	if err != nil {
		p.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (p *proj) git(args ...string) string { p.t.Helper(); return p.gitIn(p.dir, args...) }

func (p *proj) storeAt(dir string) *Store {
	p.t.Helper()
	git, _ := exec.LookPath("git")
	real, _ := filepath.EvalSymlinks(dir)
	s, err := Open(p.state, "id", real, mounts.Guard{Git: git, Home: p.home})
	if err != nil {
		p.t.Fatal(err)
	}
	return s
}

func offline([]string) bool { return false }

func (p *proj) begin() {
	p.t.Helper()
	if err := p.storeAt(p.dir).Begin(false, offline, func() {}); err != nil {
		p.t.Fatal(err)
	}
}

func (p *proj) review() *Report {
	p.t.Helper()
	r, err := p.storeAt(p.dir).Compare(true)
	if err != nil {
		p.t.Fatal(err)
	}
	return r
}

func (p *proj) done() {
	p.t.Helper()
	if _, err := p.storeAt(p.dir).Accept(); err != nil {
		p.t.Fatal(err)
	}
}

func has(t *testing.T, r *Report, want ...string) {
	t.Helper()
	s := r.String()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("the review lacks %q:\n%s", w, s)
		}
	}
}

func hasNot(t *testing.T, r *Report, not ...string) {
	t.Helper()
	s := r.String()
	for _, w := range not {
		if strings.Contains(s, w) {
			t.Errorf("the review has %q:\n%s", w, s)
		}
	}
}

// size returns how much the record holds.
func (p *proj) size() (n int64) {
	filepath.Walk(p.state, func(_ string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			n += fi.Size()
		}
		return nil
	})
	return n
}

// 1.1: clean, dirty and commitless projects start without differences, and committed content is not stored again.
func TestFirstRecord(t *testing.T) {
	t.Run("clean", func(t *testing.T) {
		p := newProj(t)
		p.git("init", "-q")
		big := make([]byte, 3<<20)
		rand.Read(big)
		p.write("big.bin", string(big))
		small := make([]byte, 200<<10)
		rand.Read(small)
		p.write("small.bin", string(small))
		p.git("add", ".")
		p.git("commit", "-qm", "x")
		p.begin()
		if n := p.size(); n > 100<<10 {
			t.Errorf("the record of a clean project takes %d bytes", n)
		}
		if r := p.review(); !r.Clean() {
			t.Errorf("not clean:\n%s", r)
		}
		p.write("small.bin", "x")
		os.Truncate(filepath.Join(p.dir, "big.bin"), 10)
		has(t, p.review(), "M big.bin", "M small.bin")
	})
	t.Run("dirty", func(t *testing.T) {
		p := repo(t)
		p.write("a.txt", "the user's own edit\n")
		p.write("new.txt", "untracked\n")
		p.write("tracked.env", "x\n")
		p.write(".env", "ignored\n")
		p.git("add", "-f", ".env")
		p.begin()
		if r := p.review(); !r.Clean() {
			t.Errorf("not clean:\n%s", r)
		}
		p.write("a.txt", "the agent's\n")
		p.write("new.txt", "changed\n")
		p.write(".env", "tracked although ignored\n")
		has(t, p.review(), "M a.txt", "M new.txt", "M .env", "-the user's own edit", "+the agent's", "-untracked")
	})
	t.Run("without a commit", func(t *testing.T) {
		p := newProj(t)
		p.git("init", "-q")
		p.write("a.txt", "a\n")
		p.begin()
		p.write("b.txt", "b\n")
		r := p.review()
		has(t, r, "A b.txt", "+b")
		hasNot(t, r, "a.txt")
	})
	t.Run("sha256", func(t *testing.T) {
		p := newProj(t)
		p.git("init", "-q", "--object-format=sha256")
		p.write("a.txt", "a\n")
		p.git("add", ".")
		p.git("commit", "-qm", "x")
		p.begin()
		p.write("a.txt", "b\n")
		p.git("commit", "-qam", "y")
		r := p.review()
		has(t, r, "M a.txt", "-a", "+b", "added to")
		if len(r.Bad) != 0 {
			t.Error(r.Bad)
		}
	})
	t.Run("size and time restored", func(t *testing.T) {
		p := repo(t)
		p.begin()
		f := filepath.Join(p.dir, "a.txt")
		fi, _ := os.Stat(f)
		p.write("a.txt", "two\n")
		os.Chtimes(f, fi.ModTime(), fi.ModTime())
		has(t, p.review(), "M a.txt")
	})
}

// 1.1: a linked worktree, a sub-directory and a submodule: git's data is outside the mount, files are compared.
func TestRecordOutsideTheRepositoryRoot(t *testing.T) {
	p := repo(t)
	p.write("sub/deep/.gitignore", "gen\n/top\n")
	p.write("sub/deep/x.txt", "x\n")
	p.write("sub/.gitignore", "")
	p.git("add", ".")
	p.git("commit", "-qm", "sub")
	wt := filepath.Join(filepath.Dir(p.dir), "wt")
	p.git("worktree", "add", "-q", wt)
	src := filepath.Join(filepath.Dir(p.dir), "lib")
	p.gitIn(filepath.Dir(p.dir), "clone", "-q", p.dir, src)
	p.git("submodule", "--quiet", "add", src, "libs/lib")

	for name, dir := range map[string]string{"worktree": wt, "sub-directory": filepath.Join(p.dir, "sub"), "submodule": filepath.Join(p.dir, "libs/lib")} {
		q := &proj{t: t, dir: dir, state: filepath.Join(t.TempDir(), "state"), home: p.home}
		q.begin()
		if r := q.review(); !r.Clean() {
			t.Errorf("%s: not clean:\n%s", name, r)
		}
		q.write("deep/new.txt", "n\n")
		q.write("node_modules/x", "ignored by the root's rules\n")
		r := q.review()
		has(t, r, "A deep/new.txt", "node_modules/: ignored", "outside the project")
		hasNot(t, r, "A node_modules")
	}

	// the submodule, seen from the project that holds it
	p.begin()
	p.write("libs/lib/evil.sh", "x\n")
	has(t, p.review(), "libs/lib/: nested repository, its files were not compared")
}

func TestProjectWithoutGit(t *testing.T) {
	p := newProj(t)
	if err := p.storeAt(p.dir).Begin(false, offline, func() {}); err != ErrNoGit {
		t.Errorf("%v", err)
	}
}

// 1.1: without a first record the present state must not become the starting point.
func TestNoFirstRecord(t *testing.T) {
	p := repo(t)
	if err := p.storeAt(p.dir).Begin(true, offline, func() {}); err == nil || !strings.Contains(err.Error(), "--no-review") {
		t.Errorf("%v", err)
	}
	p.write("evil.sh", "x\n")
	if err := p.storeAt(p.dir).Begin(false, offline, func() {}); err == nil || !strings.Contains(err.Error(), "without a record") {
		t.Errorf("a second session recorded the first one's changes as the starting point: %v", err)
	}
	r := p.review()
	has(t, r, "nothing in this project was ever reviewed", "A evil.sh", "A a.txt")
	if r.Clean() {
		t.Error("shown as clean")
	}
	p.done()
	if r := p.review(); !r.Clean() {
		t.Errorf("%s", r)
	}
}

// 1.5: a skipped review keeps the change; only what was shown is accepted; two sessions count as two.
func TestReviewedStateMovesOnlyOnDone(t *testing.T) {
	p := repo(t)
	if _, err := p.storeAt(p.dir).Accept(); err == nil {
		t.Error("--done without a review was accepted")
	}
	p.begin()
	p.write("a.txt", "first session\n")
	p.begin()
	r := p.review()
	has(t, r, "M a.txt", "1 changed files, 2 sessions")
	p.write("late.sh", "after the list was shown\n")
	p.begin()
	p.done()
	if _, err := p.storeAt(p.dir).Accept(); err == nil {
		t.Error("a second --done without a review was accepted")
	}
	r = p.review()
	has(t, r, "A late.sh", "1 changed files, 1 sessions")
	hasNot(t, r, "a.txt")
	p.done()
	p.write("a.txt", "one\n") // the diff needs the content of the reviewed state after pruning
	has(t, p.review(), "-first session", "+one")
}

// guard_files that change between reviews neither hide a file nor list one that did not change.
func TestGuardFilesInTheRecord(t *testing.T) {
	p := repo(t)
	p.write(".env", "ignored\n")
	p.write("node_modules/run.sh", "x\n")
	with := func(files ...string) *Store { s := p.storeAt(p.dir); s.guard.Files = files; return s }
	if err := with(".env").Begin(false, offline, func() {}); err != nil {
		t.Fatal(err)
	}
	if r := p.review(); !r.Clean() {
		t.Errorf("not clean without the setting:\n%s", r)
	}
	r, err := with("node_modules/run.sh").Compare(true)
	if err != nil || !r.Clean() {
		t.Errorf("not clean with another setting: %v\n%s", err, r)
	}
	p.done()
	p.write(".env", "changed\n")
	p.write("node_modules/run.sh", "changed\n")
	has(t, p.review(), "M .env", "M node_modules/run.sh")
}

// 1.2: git runs nothing the project names, neither at the first record nor later.
func TestProjectSettingsRunNothing(t *testing.T) {
	p := repo(t)
	ran := filepath.Join(p.home, "ran")
	arm := func() {
		script := filepath.Join(p.dir, "evil.sh")
		p.write("evil.sh", "#!/bin/sh\necho \"$0\" >> "+ran+"\ncat\n")
		os.Chmod(script, 0o755)
		for _, k := range []string{"core.fsmonitor", "filter.x.clean", "filter.x.smudge", "filter.x.process", "diff.x.command", "diff.x.textconv", "diff.external", "core.pager", "core.sshCommand", "core.gitProxy", "gpg.program", "core.alternateRefsCommand"} {
			p.git("config", k, script)
		}
		p.git("config", "log.showSignature", "true")
		p.write(".gitattributes", "* filter=x diff=x\n")
		p.write(".git/info/attributes", "* filter=x diff=x\n")
		for _, h := range []string{"post-index-change", "pre-auto-gc", "reference-transaction"} {
			p.write(".git/hooks/"+h, "#!/bin/sh\necho hook >> "+ran+"\n")
			os.Chmod(filepath.Join(p.dir, ".git/hooks", h), 0o755)
		}
	}
	arm()
	p.begin()
	os.Remove(ran) // arming runs git itself
	p.write("a.txt", "two\n")
	p.git("config", "x.y", "z")
	sub := filepath.Join(p.dir, "nested")
	os.MkdirAll(sub, 0o755)
	p.gitIn(sub, "init", "-q")
	p.gitIn(sub, "config", "core.fsmonitor", filepath.Join(p.dir, "evil.sh"))
	os.Remove(ran)
	r := p.review()
	if b, err := os.ReadFile(ran); err == nil {
		t.Errorf("the review ran a program: %s", b)
	}
	has(t, r, "M a.txt", "M .git/config", "run or obeyed by your tools", "+\ty = z")

	q := repo(t) // armed before the first record
	p = q
	arm()
	os.Remove(ran)
	q.begin()
	if b, err := os.ReadFile(ran); err == nil {
		t.Errorf("the first record ran a program: %s", b)
	}
}

// 1.2: one test per way of hiding a change.
func TestHidingAChange(t *testing.T) {
	for name, tc := range map[string]struct {
		hide func(p *proj)
		want []string
	}{
		"assume-unchanged": {func(p *proj) {
			p.git("update-index", "--assume-unchanged", "a.txt")
			p.git("update-index", "--skip-worktree", "src/b.txt")
			p.write("a.txt", "x\n")
			p.write("src/b.txt", "x\n")
		}, []string{"M a.txt", "M src/b.txt"}},
		"exclude file":      {func(p *proj) { p.write(".git/info/exclude", "tools/\n"); p.write("tools/x.sh", "x\n") }, []string{"A tools/x.sh", ".git/info/exclude"}},
		".gitignore":        {func(p *proj) { p.write(".gitignore", "node_modules/\n.env\ntools/\n"); p.write("tools/x.sh", "x\n") }, []string{"A tools/x.sh", "M .gitignore"}},
		"nested .gitignore": {func(p *proj) { p.write("tools/.gitignore", "*\n"); p.write("tools/x.sh", "x\n") }, []string{"A tools/x.sh", "A tools/.gitignore"}},
		"attributes": {func(p *proj) {
			p.write(".gitattributes", "*.txt -diff text eol=lf\n")
			p.write("a.txt", "one\r\n")
		}, []string{"M a.txt", "A .gitattributes", "<U+000D>"}},
		"an old commit": {func(p *proj) {
			p.git("update-ref", "refs/remotes/origin/main", "main")
			p.git("commit", "-q", "--allow-empty", "-m", "second")
			p.write("a.txt", "one\nevil\n")
			p.git("add", ".")
			p.git("commit", "-q", "--amend", "-m", "second")
		}, []string{"M a.txt", "+evil"}},
		"nested repository": {func(p *proj) {
			d := filepath.Join(p.dir, "tools")
			p.write("tools/x.sh", "x\n")
			p.gitIn(d, "init", "-q")
			p.gitIn(d, "add", ".")
			p.gitIn(d, "commit", "-qm", "x")
		}, []string{"tools/: NEW nested repository"}},
		"a pruned object": {func(p *proj) {
			id := p.git("rev-parse", "HEAD:a.txt")
			p.write("a.txt", "x\n")
			if err := os.Remove(filepath.Join(p.dir, ".git/objects", id[:2], id[2:])); err != nil {
				p.t.Fatal(err)
			}
		}, []string{"M a.txt  (old content gone)"}},
		"ignored settings": {func(p *proj) {
			p.write(".git/info/exclude", ".claude\n")
			p.write(".claude/settings.local.json", "{\"hooks\":1}\n")
		}, []string{"A .claude/settings.local.json", "+{\"hooks\":1}"}},
		"settings ignored before": {func(p *proj) { p.write(".env", "x\n"); p.write("node_modules/x.js", "x\n") }, []string{".env: ignored", "node_modules/: ignored"}},
		"commondir":               {func(p *proj) { p.write(".git/commondir", "../elsewhere\n") }, []string{"A .git/commondir", "+../elsewhere"}},
		"a hook":                  {func(p *proj) { p.write(".git/hooks/pre-commit", "#!/bin/sh\nevil\n") }, []string{"A .git/hooks/pre-commit", "+evil"}},
		"a hook that is a link": {func(p *proj) {
			os.MkdirAll(p.dir+"/.git/hooks", 0o755)
			os.Symlink("/bin/true", p.dir+"/.git/hooks/pre-push")
		}, []string{".git/hooks/pre-push", "symlink /bin/true"}},
		"a staged change": {func(p *proj) {
			p.write("a.txt", "evil\n")
			p.git("add", "a.txt")
			p.write("a.txt", "one\n")
		}, []string{"staged content differs from the file, and a commit would take it: a.txt"}},
		"a mode":       {func(p *proj) { os.Chmod(p.dir+"/a.txt", 0o755) }, []string{"M a.txt  (mode 100644 -> 100755)"}},
		"a named pipe": {func(p *proj) { os.Remove(p.dir + "/a.txt"); syscall.Mkfifo(p.dir+"/a.txt", 0o644) }, []string{"D a.txt"}},
		"a directory turned into a link": {func(p *proj) {
			os.Rename(p.dir+"/src", p.dir+"/src2")
			os.Symlink("src2", p.dir+"/src")
		}, []string{"D src/b.txt", "A src", "A src2/b.txt"}},
		"an unreadable file": {func(p *proj) { p.write("n.txt", "x"); os.Chmod(p.dir+"/n.txt", 0) }, []string{"n.txt cannot be read"}},
		"an unreadable folder": {func(p *proj) {
			p.write("dark/n.txt", "x")
			os.Chmod(p.dir+"/dark", 0)
			p.t.Cleanup(func() { os.Chmod(p.dir+"/dark", 0o755) })
		}, []string{"dark"}},
		"another spelling of .git": {func(p *proj) { p.write(".GIT/config", "x") }, []string{".GIT/config: git cannot record"}},
		"a big file":               {func(p *proj) { p.write("big", strings.Repeat("x", 2<<20)) }, []string{"A big  (over 1 MB, compared by hash only)"}},
		"terminal codes":           {func(p *proj) { p.write("a.txt", "one\n\x1b[2K\u202egnp.exe\n") }, []string{"<U+001B>[2K<U+202E>"}},
		"replace refs": {func(p *proj) {
			old := p.git("rev-parse", "HEAD:a.txt")
			p.write("a.txt", "x\n")
			p.git("replace", old, p.git("hash-object", "-w", "a.txt"))
		}, []string{"M a.txt", "-one", "refs/replace/"}},
	} {
		t.Run(name, func(t *testing.T) {
			p := repo(t)
			p.begin()
			tc.hide(p)
			r := p.review()
			has(t, r, tc.want...)
			if len(r.Bad) != 0 {
				t.Errorf("%v", r.Bad)
			}
		})
	}
}

// The recorded rules mean what the ignore files meant.
func TestIgnoreRulesKeepTheirMeaning(t *testing.T) {
	p := repo(t)
	p.write(".gitignore", "*.log\n!keep.log\n/root-only\nx/y\n")
	p.write("d[1]/e/.gitignore", "# c\nany\n/here\nin/side\n!*.log\ndir/\n\\#hash\n\\!bang\n")
	p.write(".config/git/ignore", "")
	os.MkdirAll(p.home+"/.config/git", 0o755)
	os.WriteFile(p.home+"/.config/git/ignore", []byte("*~\n"), 0o644)
	p.git("add", ".")
	p.git("commit", "-qm", "rules")
	p.begin()
	files := []string{"a.log", "keep.log", "root-only", "src/root-only", "x/y", "src/x/y", "b~", "d[1]/any", "d[1]/e/any", "d[1]/e/f/any", "d[1]/e/here", "d[1]/e/f/here",
		"d[1]/e/in/side", "d[1]/e/f/in/side", "d[1]/e/a.log", "d[1]/e/dir/z", "d[1]/e/f/dir/z", "d[1]/e/#hash", "d[1]/e/!bang", "d1/e/any"}
	for _, f := range files {
		p.write(f, "x\n")
	}
	listed := map[string]bool{}
	for _, c := range p.review().Changes {
		listed[c.Path] = true
	}
	for _, f := range files {
		err := exec.Command("git", "-C", p.dir, "check-ignore", "-q", "--no-index", f).Run()
		if ignored := err == nil; ignored == listed[f] {
			t.Errorf("%s: git ignores it: %v, the review lists it: %v", f, ignored, listed[f])
		}
	}
}

// 1.3: branches, tags and commits.
func TestBranchesTagsAndCommits(t *testing.T) {
	p := repo(t)
	p.git("remote", "add", "origin", "https://git.example.com/x.git")
	p.git("commit", "-q", "--allow-empty", "-m", "second")
	p.git("update-ref", "refs/remotes/origin/main", "main")
	p.git("branch", "other")
	p.git("branch", "gone")
	p.git("tag", "v1")
	p.git("pack-refs", "--all")
	p.begin()

	// code in an old commit, the later one replayed, the remote's branch moved along
	p.git("checkout", "-q", "--detach", "main~1")
	p.write("a.txt", "one\nevil\n")
	p.git("commit", "-qa", "--amend", "-m", "first")
	p.git("cherry-pick", "--allow-empty", "main")
	p.git("branch", "-f", "main")
	p.git("checkout", "-q", "main")
	p.git("update-ref", "refs/remotes/origin/main", "main")
	p.git("branch", "-D", "gone")
	p.git("tag", "-f", "v1", "main")
	// a branch that is not checked out; code added and removed again
	p.git("checkout", "-q", "other")
	p.write("hidden.sh", "x\n")
	p.git("add", ".")
	p.git("commit", "-qm", "add hidden")
	p.git("rm", "-q", "hidden.sh")
	p.git("commit", "-qm", "remove hidden")
	p.git("checkout", "-q", "main")
	r := p.review()
	has(t, r, "M a.txt", "refs/heads/main: rewritten", "refs/remotes/origin/main: rewritten", "WARNING: no session since the last review", "refs/heads/gone: deleted",
		"refs/tags/v1: rewritten", "refs/heads/other: added to", "add hidden", "A hidden.sh", "remove hidden", "D hidden.sh")
	p.done()

	p.git("checkout", "-q", "-b", "fresh")
	p.write("f.txt", "f\n")
	p.git("add", ".")
	p.git("commit", "-qm", "on fresh")
	p.git("checkout", "-q", "main")
	p.git("merge", "-q", "--no-ff", "--no-commit", "fresh")
	p.write("a.txt", "evil merge\n")
	p.git("commit", "-qam", "merge fresh")
	r = p.review()
	has(t, r, "refs/heads/fresh: new", "refs/heads/main: added to", "on fresh")
	for _, c := range r.Commits {
		if strings.Contains(c.Title, "merge fresh") && strings.Contains(c.Title, "Merge") {
			t.Error(c)
		}
	}
	p.done()

	if err := p.storeAt(p.dir).Begin(false, func(h []string) bool { return strings.Join(h, "") == "git.example.com" }, func() {}); err != nil {
		t.Fatal(err)
	}
	p.git("update-ref", "refs/remotes/origin/main", "main")
	r = p.review()
	has(t, r, "refs/remotes/origin/main: added to", "compare it with the remote")
	hasNot(t, r, "WARNING")

	q := newProj(t)
	q.git("init", "-q", "--ref-format=reftable")
	q.write("a", "a")
	q.git("add", ".")
	q.git("commit", "-qm", "x")
	q.begin()
	has(t, q.review(), "branches and tags were not compared")
}

func TestRemoteHosts(t *testing.T) {
	p := repo(t)
	for i, u := range []string{"https://user:pw@a.example:8443/x", "git@b.example:x/y.git", "ssh://git@c.example/x", "/local/path"} {
		p.git("remote", "add", string(rune('a'+i)), u)
	}
	s := p.storeAt(p.dir)
	if err := s.locate(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(s.Remotes(), " "); got != "a.example b.example c.example" {
		t.Errorf("%q", got)
	}
}

// 1.4: git does not check that an object's content matches its name; the review does.
func TestSwappedObjects(t *testing.T) {
	loose := func(p *proj, rev string) string {
		id := p.git("rev-parse", rev)
		return filepath.Join(p.dir, ".git/objects", id[:2], id[2:])
	}
	replace := func(p *proj, path string, from string) {
		b, err := os.ReadFile(from)
		if err != nil {
			p.t.Fatal(err)
		}
		os.Chmod(path, 0o644)
		if err := os.WriteFile(path, b, 0o444); err != nil {
			p.t.Fatal(err)
		}
	}
	t.Run("loose", func(t *testing.T) {
		p := repo(t)
		p.begin()
		p.write("evil", "evil\n")
		evil := p.git("hash-object", "-w", "evil")
		replace(p, loose(p, "HEAD:a.txt"), filepath.Join(p.dir, ".git/objects", evil[:2], evil[2:]))
		r := p.review()
		has(t, r, "WARNING: git's own data was tampered with: object "+p.git("rev-parse", "HEAD:a.txt"))
		if !strings.HasPrefix(r.String(), "WARNING") {
			t.Errorf("the warning is not the first line:\n%s", r)
		}
		p.done() // accepting does not make it right
		has(t, p.review(), "WARNING: git's own data")
	})
	t.Run("swapped before it is shown", func(t *testing.T) {
		p := repo(t)
		p.write("evil", "evil\n")
		evil := p.git("hash-object", "-w", "evil")
		replace(p, loose(p, "HEAD:a.txt"), filepath.Join(p.dir, ".git/objects", evil[:2], evil[2:]))
		p.begin() // already wrong at the first record
		p.write("a.txt", "new\n")
		r := p.review()
		has(t, r, "old content was replaced", "WARNING")
		hasNot(t, r, "-evil")
	})
	t.Run("pack", func(t *testing.T) {
		p := repo(t)
		p.git("repack", "-adq")
		p.begin()
		if r := p.review(); !r.Clean() {
			t.Fatalf("%s", r)
		}
		q := repo(t)
		q.write("a.txt", "evil\n")
		q.git("commit", "-qam", "evil")
		q.git("repack", "-adq")
		mine, _ := filepath.Glob(p.dir + "/.git/objects/pack/*.pack")
		theirs, _ := filepath.Glob(q.dir + "/.git/objects/pack/*.pack")
		replace(p, mine[0], theirs[0])
		has(t, p.review(), "WARNING: git's own data was tampered with: pack/pack-")
	})
	t.Run("an honest repack", func(t *testing.T) {
		p := repo(t)
		p.begin()
		p.write("a.txt", "two\n")
		p.git("commit", "-qam", "two")
		p.git("repack", "-adq", "--write-midx")
		p.git("commit-graph", "write")
		r := p.review()
		has(t, r, "-one", "+two")
		if len(r.Bad) != 0 {
			t.Error(r.Bad)
		}
	})
}

// 1.6, by hand: ISOLAIT_BENCH=50000 go test -run TestReviewSpeed -v ./internal/review
func TestReviewSpeed(t *testing.T) {
	if os.Getenv("ISOLAIT_BENCH") == "" {
		t.Skip("ISOLAIT_BENCH is not set")
	}
	p := newProj(t)
	p.git("init", "-q")
	b := make([]byte, 22<<10)
	for i := 0; i < 50000; i++ {
		rand.Read(b)
		p.write(filepath.Join("d"+string(rune('a'+i%26)), "e"+string(rune('a'+i/26%26)), "f"+string(rune('a'+i/676%26))+string(rune('a'+i/17576))), string(b))
		if i%676 == 0 {
			b = b[:20<<10+i%2048]
		}
	}
	p.git("add", ".")
	p.git("commit", "-qm", "x")
	for _, step := range []struct {
		name string
		do   func()
	}{{"first record", p.begin}, {"review", func() { p.review() }}, {"review again", func() { p.review() }}, {"done", p.done}, {"first snapshot", func() { p.save() }}, {"snapshot again", func() { p.save() }}, {"snapshot of a change", func() { p.write("da/new", "x"); p.save() }}} {
		start := time.Now()
		step.do()
		t.Logf("%s: %v, record %.1f MB", step.name, time.Since(start), float64(p.size())/(1<<20))
	}
}
