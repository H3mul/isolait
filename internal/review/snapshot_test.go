package review

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/mounts"
)

func (p *proj) snaps() *Store { return p.snapsAt(p.dir) }

func (p *proj) snapsAt(dir string) *Store {
	p.t.Helper()
	git, _ := exec.LookPath("git")
	s, err := OpenSnapshots(p.state, "id", dir, mounts.Guard{Git: git})
	if err != nil {
		p.t.Fatal(err)
	}
	return s
}

func (p *proj) save() Saved {
	p.t.Helper()
	r, err := p.snaps().Save(context.Background())
	if err != nil {
		p.t.Fatal(err)
	}
	return r
}

// restore writes the newest snapshot into a new directory and returns it.
func (p *proj) restore() string {
	p.t.Helper()
	s := p.snaps()
	l, err := s.Snapshots()
	if err != nil || len(l) == 0 {
		p.t.Fatalf("no snapshot: %v", err)
	}
	dir := filepath.Join(p.t.TempDir(), "back")
	if _, _, err := s.Restore(l[0].ID, dir); err != nil {
		p.t.Fatal(err)
	}
	return dir
}

func (p *proj) want(dir string, files map[string]string) {
	p.t.Helper()
	for n, c := range files {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if c == "" && err == nil {
			p.t.Errorf("%s was saved", n)
		} else if c != "" && string(b) != c {
			p.t.Errorf("%s = %q, want %q (%v)", n, b, c, err)
		}
	}
}

// push makes everything there is look pushed.
func (p *proj) push() { p.git("update-ref", "refs/remotes/origin/main", "HEAD") }

// The scenario the feature exists for: uncommitted work and .git are gone, and both come back.
func TestSnapshotAndRestore(t *testing.T) {
	p := repo(t)
	p.git("config", "remote.origin.url", "https://example.com/x.git")
	p.push()
	p.git("branch", "pushed")
	p.write("a.txt", "local commit\n")
	p.git("commit", "-qam", "never pushed")
	p.git("checkout", "-qb", "side")
	p.write("side.txt", "side\n")
	p.git("add", ".")
	p.git("commit", "-qm", "on a branch")
	p.git("checkout", "-q", "main")
	p.write("src/b.txt", "stashed\n")
	p.git("stash", "-q")
	p.write("a.txt", "not committed\n")
	p.write("new.txt", "untracked\n")
	p.write(".env", "ignored\n")
	p.write("node_modules/x.js", "ignored\n")
	os.Remove(filepath.Join(p.dir, "src/b.txt"))
	os.Symlink("a.txt", filepath.Join(p.dir, "link"))
	os.Chmod(filepath.Join(p.dir, "new.txt"), 0o755)
	r := p.save()
	if !r.First || r.NoRemote || r.Size == 0 || len(r.Notes) != 0 {
		t.Errorf("%+v", r)
	}
	os.RemoveAll(filepath.Join(p.dir, ".git"))
	os.Remove(filepath.Join(p.dir, "a.txt"))

	d := p.restore()
	p.want(d, map[string]string{"a.txt": "not committed\n", "new.txt": "untracked\n", "link": "not committed\n", ".env": "", "node_modules/x.js": "", "src/b.txt": ""})
	if fi, err := os.Stat(filepath.Join(d, "new.txt")); err != nil || fi.Mode()&0o100 == 0 {
		t.Errorf("the executable bit is lost: %v", err)
	}
	if got := p.gitIn(d, "log", "--format=%s", "main"); got != "never pushed" {
		t.Errorf("main has %q: want the commit no remote has, and not the history before it", got)
	}
	if got := p.gitIn(d, "show", "side:side.txt") + p.gitIn(d, "show", "stash@{0}:src/b.txt") + p.gitIn(d, "symbolic-ref", "HEAD") + p.gitIn(d, "config", "remote.origin.url"); got != "sidestashedrefs/heads/mainhttps://example.com/x.git" {
		t.Errorf("branch, stash, HEAD, remote: %q", got)
	}
	if got := p.gitIn(d, "status", "--porcelain"); got != "M a.txt\n D src/b.txt\n?? link\n?? new.txt" {
		t.Errorf("status:\n%s", got)
	}
	p.gitIn(d, "fsck", "--connectivity-only")
	if _, err := os.Stat(filepath.Join(d, ".git/info/attributes")); err == nil {
		t.Error("isolait's own attributes stay in the restored project")
	}
}

// A stash is a commit whose parents git needs to apply it, also when a remote has them.
func TestSnapshotOfAStashOnPushedWork(t *testing.T) {
	p := repo(t)
	p.write("a.txt", "two\n")
	p.git("commit", "-qam", "second")
	p.push()
	p.write("a.txt", "stashed\n")
	p.write("other", "untracked\n")
	p.git("stash", "-q", "-u")
	p.git("commit", "-q", "--allow-empty", "-m", "later")
	p.push()
	p.save()
	d := p.restore()
	p.gitIn(d, "stash", "pop", "-q")
	p.want(d, map[string]string{"a.txt": "stashed\n", "other": "untracked\n"})
}

func TestSnapshotLeavesOutHistoryARemoteHas(t *testing.T) {
	p := repo(t)
	big := make([]byte, 300_000)
	for i := 0; i < 10; i++ {
		rand.Read(big)
		p.write("big", string(big))
		p.git("add", ".")
		p.git("commit", "-qm", fmt.Sprint(i))
	}
	p.push()
	p.git("branch", "pushed")
	p.git("checkout", "-qb", "work")
	p.write("w", "w\n")
	p.git("add", ".")
	p.git("commit", "-qm", "work")
	if r := p.save(); r.Size > 700_000 || r.NoRemote {
		t.Errorf("%d bytes: the history is in", r.Size)
	}
	d := p.restore()
	if got := p.gitIn(d, "log", "--format=%s", "--all"); got != "work" {
		t.Errorf("commits: %q", got)
	}

	p.git("update-ref", "-d", "refs/remotes/origin/main") // no remote any more: this is the only copy
	if r := p.save(); r.Size < 3_000_000 || !r.NoRemote {
		t.Errorf("%d bytes, no remote %v: the history is not in", r.Size, r.NoRemote)
	}
	if got := p.gitIn(p.restore(), "rev-list", "--count", "HEAD"); got != "12" {
		t.Errorf("%s commits, want 12", got)
	}
}

func TestSnapshotOfOddRepositories(t *testing.T) {
	t.Run("detached", func(t *testing.T) {
		p := repo(t)
		p.push()
		p.git("checkout", "-q", "--detach")
		p.git("commit", "-q", "--allow-empty", "-m", "detached")
		id := p.git("rev-parse", "HEAD")
		p.save()
		if got := p.gitIn(p.restore(), "rev-parse", "HEAD"); got != id {
			t.Errorf("HEAD %s, want %s", got, id)
		}
	})
	t.Run("no commits", func(t *testing.T) {
		p := newProj(t)
		p.git("init", "-q", "-b", "main")
		p.write("a", "a\n")
		p.save()
		d := p.restore()
		p.want(d, map[string]string{"a": "a\n"})
		if got := p.gitIn(d, "symbolic-ref", "HEAD"); got != "refs/heads/main" {
			t.Error(got)
		}
	})
	t.Run("linked worktree", func(t *testing.T) {
		p := repo(t)
		w := filepath.Join(filepath.Dir(p.dir), "wt")
		p.git("worktree", "add", "-q", "-b", "wt", w)
		os.WriteFile(filepath.Join(w, "n"), []byte("n\n"), 0o644)
		p.gitIn(w, "add", ".")
		p.gitIn(w, "commit", "-qm", "in the worktree")
		if _, err := p.snapsAt(w).Save(context.Background()); err != nil {
			t.Fatal(err)
		}
		d := p.restore()
		p.want(d, map[string]string{"n": "n\n"})
		if got := p.gitIn(d, "log", "-1", "--format=%s %D"); got != "in the worktree HEAD -> wt" {
			t.Error(got)
		}
	})
	t.Run("shallow clone", func(t *testing.T) {
		p := repo(t)
		p.write("a.txt", "two\n")
		p.git("commit", "-qam", "second")
		c := filepath.Join(filepath.Dir(p.dir), "clone")
		p.git("clone", "-q", "--depth=1", "file://"+p.dir, c)
		p.gitIn(c, "commit", "-q", "--allow-empty", "-m", "mine")
		p.gitIn(c, "update-ref", "-d", "refs/remotes/origin/main") // the harder case: everything there is, is saved
		p.gitIn(c, "update-ref", "-d", "refs/remotes/origin/HEAD")
		if r, err := p.snapsAt(c).Save(context.Background()); err != nil || len(r.Notes) != 0 {
			t.Fatal(err, r.Notes)
		}
		if got := p.gitIn(p.restore(), "log", "--format=%s"); got != "mine\nsecond" {
			t.Errorf("%q", got)
		}
	})
	t.Run("repository inside", func(t *testing.T) {
		p := repo(t)
		p.gitIn(p.dir, "init", "-q", "inner")
		p.write("inner/x", "x\n")
		if r := p.save(); strings.Join(r.NotSaved, " ") != "inner/" {
			t.Errorf("not named: %v", r.NotSaved)
		}
	})
	t.Run("part of a repository", func(t *testing.T) {
		p := repo(t)
		p.write("src/b.txt", "changed\n")
		if _, err := p.snapsAt(filepath.Join(p.dir, "src")).Save(context.Background()); err != nil {
			t.Fatal(err)
		}
		d := p.restore()
		p.want(d, map[string]string{"src/b.txt": "changed\n", "a.txt": "one\n"})
		if got := p.gitIn(d, "status", "--porcelain"); got != "M src/b.txt" {
			t.Errorf("%q", got)
		}
	})
	t.Run("no git", func(t *testing.T) {
		p := newProj(t)
		if _, err := p.snaps().Save(context.Background()); err != ErrNoGit {
			t.Errorf("%v", err)
		}
	})
}

// Ignore rules come from the project, from its private list and from the user; a tracked file is saved although ignored.
func TestSnapshotIgnoreRules(t *testing.T) {
	p := repo(t)
	os.MkdirAll(filepath.Join(p.home, ".config/git"), 0o755)
	os.WriteFile(filepath.Join(p.home, ".config/git/ignore"), []byte("mine.log\n"), 0o644)
	p.write(".git/info/exclude", "private/\n")
	p.write("mine.log", "x\n")
	p.write("private/x", "x\n")
	p.write("kept.log", "kept\n")
	p.write("later/x", "x\n")
	p.save()
	p.write(".gitignore", "*.log\nlater/\n")
	p.git("add", "-f", "kept.log")
	p.save()
	p.want(p.restore(), map[string]string{"mine.log": "", "private/x": "", "kept.log": "kept\n", "later/x": ""})
}

// Nothing the project configures runs, and what git's data holds is checked while it is copied.
func TestSnapshotRunsNothing(t *testing.T) {
	p := repo(t)
	ran := filepath.Join(p.home, "ran")
	evil := filepath.Join(p.home, "evil")
	os.WriteFile(evil, []byte("#!/bin/sh\necho \"$0\" >> "+ran+"\ncat\n"), 0o755)
	p.write(".gitattributes", "* filter=x diff=x\n")
	for _, k := range []string{"filter.x.clean", "filter.x.smudge", "filter.x.process", "core.fsmonitor", "uploadpack.packObjectsHook", "core.alternateRefsCommand", "diff.x.textconv", "core.pager"} {
		p.git("config", k, evil)
	}
	p.git("config", "core.hooksPath", p.home)
	os.Link(evil, filepath.Join(p.home, "reference-transaction"))
	p.write("a.txt", "changed\n")
	p.save()
	p.write("a.txt", "again\n")
	p.save()
	p.want(p.restore(), map[string]string{"a.txt": "again\n"})
	if b, err := os.ReadFile(ran); err == nil {
		t.Errorf("a program of the project ran: %s", b)
	}
}

func TestTenSnapshotsAreKept(t *testing.T) {
	p := repo(t)
	for i := 0; i < 11; i++ {
		p.write("n", fmt.Sprint(i))
		if r := p.save(); r.Same {
			t.Fatal("a change was taken for none")
		}
	}
	if r := p.save(); !r.Same {
		t.Error("a snapshot of the same state was added: ten quiet starts would push out every older one")
	}
	l, err := p.snaps().Snapshots()
	if err != nil || len(l) != 10 {
		t.Fatalf("%d snapshots, %v", len(l), err)
	}
	d := filepath.Join(t.TempDir(), "x")
	if _, _, err := p.snaps().Restore(l[9].ID, d); err != nil {
		t.Fatal(err)
	}
	p.want(d, map[string]string{"n": "1"})
}

func TestRestoreRefusesAnExistingDirectory(t *testing.T) {
	p := repo(t)
	p.save()
	l, _ := p.snaps().Snapshots()
	p.write("a.txt", "present\n")
	if _, _, err := p.snaps().Restore(l[0].ID, p.dir); err == nil {
		t.Error("restored over the project")
	}
	p.want(p.dir, map[string]string{"a.txt": "present\n"})
	d := filepath.Join(t.TempDir(), "x")
	for _, id := range []string{"nope", "../x", ""} {
		if _, _, err := p.snaps().Restore(id, d); err == nil {
			t.Errorf("snapshot %q restored", id)
		}
	}
	if _, err := os.Lstat(d); err == nil {
		t.Error("a failed restore leaves a directory")
	}
}

// A link the project holds is restored as a link, and nothing is written through it.
func TestRestoreStaysInTheNewDirectory(t *testing.T) {
	p := repo(t)
	out := filepath.Join(p.home, "outside")
	os.MkdirAll(out, 0o755)
	os.Symlink(out, filepath.Join(p.dir, "dir"))
	p.git("add", ".")
	p.git("commit", "-qm", "link")
	p.save()
	d := p.restore()
	if l, err := os.Readlink(filepath.Join(d, "dir")); err != nil || l != out {
		t.Errorf("%q %v", l, err)
	}
	if es, _ := os.ReadDir(out); len(es) != 0 {
		t.Errorf("written outside: %v", es)
	}
}

func TestSnapshotFailsInTime(t *testing.T) {
	p := repo(t)
	hang := filepath.Join(p.home, "git")
	os.WriteFile(hang, []byte("#!/bin/sh\nsleep 30 & wait\n"), 0o755)
	s, _ := OpenSnapshots(p.state, "id", p.dir, mounts.Guard{Git: hang})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := s.Save(ctx); err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
	if syscall.Getuid() != 0 {
		os.MkdirAll(filepath.Join(p.state, "workspaces"), 0o755)
		os.RemoveAll(filepath.Join(p.state, "workspaces", "id"))
		os.Chmod(filepath.Join(p.state, "workspaces"), 0o500)
		defer os.Chmod(filepath.Join(p.state, "workspaces"), 0o700)
		if _, err := p.snaps().Save(context.Background()); err == nil {
			t.Error("a directory that cannot be written gave no error")
		}
	}
}

func TestGitDataSize(t *testing.T) {
	p := repo(t)
	junk := make([]byte, 3<<20)
	rand.Read(junk)
	p.write("node_modules/x", string(junk))
	p.write("untracked", string(junk))
	if n, err := p.snaps().GitData(); err != nil || n == 0 || n > 1<<20 {
		t.Errorf("%d bytes, %v: ignored and untracked files count", n, err)
	}
	p.git("add", "untracked")
	if n, _ := p.snaps().GitData(); n < 3<<20 {
		t.Errorf("%d bytes: git's objects do not count", n)
	}
}

func TestSnapshotNamesLargeNewFiles(t *testing.T) {
	p := repo(t)
	p.save()
	junk := make([]byte, 3<<20)
	rand.Read(junk)
	p.write("dump.bin", string(junk))
	r := p.save()
	if r.First || r.Added < 3<<20 || len(r.Largest) == 0 || r.Largest[0] != "dump.bin" {
		t.Errorf("%+v", r)
	}
}

// A link in HEAD on the way to the project must not lead the restore out of its directory.
func TestRestoreOfASubdirectoryBehindALink(t *testing.T) {
	p := repo(t)
	out := filepath.Join(p.home, "outside")
	os.MkdirAll(filepath.Join(out, "b"), 0o755)
	os.WriteFile(filepath.Join(out, "b/keep"), []byte("keep"), 0o644)
	os.Symlink(out, filepath.Join(p.dir, "a"))
	p.write("rest", "r\n")
	p.git("add", ".")
	p.git("commit", "-qm", "link")
	os.Remove(filepath.Join(p.dir, "a"))
	p.write("a/b/new", "n\n")
	if _, err := p.snapsAt(filepath.Join(p.dir, "a/b")).Save(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.want(p.restore(), map[string]string{"a/b/new": "n\n", "rest": "r\n"})
	if _, err := os.Stat(filepath.Join(out, "b/keep")); err != nil {
		t.Error("the restore deleted a file outside its directory")
	}
}

// The agent can write any name into .git/refs. It costs neither the snapshot nor the commit.
func TestSnapshotWithImpossibleBranchNames(t *testing.T) {
	p := repo(t)
	p.git("commit", "-q", "--allow-empty", "-m", "odd")
	odd := p.git("rev-parse", "HEAD")
	for _, n := range []string{"bad..name", "x y", "x\ndelete refs-snapshots", "ok"} {
		p.write(".git/refs/heads/"+n, odd+"\n")
	}
	p.git("reset", "-q", "--hard", "HEAD~1")
	if r := p.save(); len(r.Notes) != 0 {
		t.Errorf("%q", r.Notes)
	}
	d := p.restore()
	if got := p.gitIn(d, "rev-parse", "ok", "refs/isolait/"+odd); got != odd+"\n"+odd {
		t.Errorf("%q", got)
	}
}

func TestSnapshotNamesWhatItCannotRead(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	p := repo(t)
	os.Chmod(filepath.Join(p.dir, "src"), 0)
	defer os.Chmod(filepath.Join(p.dir, "src"), 0o755)
	if r := p.save(); !strings.Contains(strings.Join(r.Notes, "\n"), "src/b.txt cannot be read") {
		t.Errorf("%q", r.Notes)
	}
}

// A file deleted before the snapshot stays deleted, although HEAD has it.
func TestRestoreOfASubdirectoryWithoutADeletedFile(t *testing.T) {
	p := repo(t)
	p.write("src/gone", "g\n")
	p.git("add", ".")
	p.git("commit", "-qm", "gone")
	os.Remove(filepath.Join(p.dir, "src/gone"))
	if _, err := p.snapsAt(filepath.Join(p.dir, "src")).Save(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(p.restore(), "src/gone")); err == nil {
		t.Error("the deleted file is back")
	}
}
