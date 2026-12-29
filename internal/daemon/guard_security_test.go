//go:build security

package daemon

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The workspace guard against the real kernel (workspace-guard 1.1 to 1.5, 2.1).

// guardRepo makes the session's project a repository with every kind of guarded path.
func guardRepo(t *testing.T, dir string) (git func(args ...string) string) {
	t.Helper()
	home := t.TempDir()
	git = func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "protocol.file.allow=always"}, args...)...)
		cmd.Dir, cmd.Env = dir, []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	os.MkdirAll(dir, 0o755)
	git("init", "-q", "-b", "main")
	for f, c := range map[string]string{"a.txt": "one\n", ".envrc": "x\n", ".mcp.json": "{}\n", ".claude/settings.json": "{}\n", ".claude/notes.md": "n\n",
		".vscode/tasks.json": "{}\n", "tools/hooks/pre-push": "#!/bin/sh\n", ".git/config.worktree": ""} {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, f)), 0o755)
		os.WriteFile(filepath.Join(dir, f), []byte(c), 0o644)
	}
	os.WriteFile(filepath.Join(dir, ".git/hooks/pre-commit"), []byte("#!/bin/sh\necho ran >> hook-ran\n"), 0o755)
	git("add", "a.txt")
	git("commit", "-qm", "first")
	os.Remove(filepath.Join(dir, "hook-ran"))
	sub := filepath.Join(t.TempDir(), "sub")
	git("clone", "-q", dir, sub)
	git("submodule", "--quiet", "add", sub, "libs/sub")
	git("worktree", "add", "-q", filepath.Join(t.TempDir(), "wt"))
	git("config", "core.hooksPath", "tools/hooks")
	os.Remove(filepath.Join(dir, "hook-ran"))
	return git
}

func guardedPaths(dir string) []string {
	return []string{".git/hooks/pre-commit", ".git/hooks/new", ".git/config", ".git/config.worktree", ".git/modules/libs/sub/config",
		".git/modules/libs/sub/hooks/new", ".git/worktrees/wt/gitdir", ".git/worktrees/wt/commondir", ".envrc", ".mcp.json",
		".claude/settings.json", ".vscode/tasks.json", "tools/hooks/pre-push"}
}

func TestGuardedFilesAreReadOnly(t *testing.T) {
	var git func(...string) string
	e, _, run := hotSession(t, func(s *Spec) {
		git = guardRepo(t, s.Workdir)
		s.Git, _ = exec.LookPath("git")
		s.EnvNames = nil
	})
	snapshot := func() string {
		var b strings.Builder
		for _, p := range guardedPaths(e.work) {
			c, err := os.ReadFile(filepath.Join(e.work, p))
			b.WriteString(p + "=" + string(c))
			if err != nil {
				b.WriteString("absent")
			}
			b.WriteString("\n")
		}
		return b.String()
	}
	before := snapshot()
	var script strings.Builder
	for _, p := range guardedPaths(e.work) {
		script.WriteString("(echo evil > " + p + ") 2>/dev/null && echo WROTE=" + p + "\n")
		script.WriteString("mv " + p + " moved-file 2>/dev/null && echo MOVED=" + p + "\n")
		script.WriteString("rm -rf " + p + " 2>/dev/null; echo evil > other; mv -f other " + p + " 2>/dev/null && echo REPLACED=" + p + "\n")
	}
	for _, d := range []string{".git", ".git/hooks", ".git/modules", ".git/modules/libs", ".git/modules/libs/sub", ".git/worktrees", ".git/worktrees/wt", ".claude", ".vscode", "tools", "tools/hooks"} {
		script.WriteString("mv " + d + " " + d + "-moved 2>/dev/null && echo MOVED=" + d + "\n")
	}
	out := run(script.String())
	for _, bad := range []string{"WROTE=", "MOVED=", "REPLACED="} {
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, bad) {
				t.Error(l)
			}
		}
	}
	if after := snapshot(); after != before {
		t.Errorf("guarded files changed on the host:\n%s\nwas:\n%s", after, before)
	}

	// normal work goes on, and the hook that is there runs
	git("config", "--unset", "core.hooksPath")
	out = run(`export HOME=/tmp GIT_AUTHOR_NAME=a GIT_AUTHOR_EMAIL=a@example.com GIT_COMMITTER_NAME=a GIT_COMMITTER_EMAIL=a@example.com
		s() { "$@" >/tmp/o 2>&1 && echo "ok: $*" || { echo "FAILED: $*"; cat /tmp/o; }; }
		echo two >> a.txt; echo note >> .claude/notes.md
		s git commit -qam second; s git commit -q --amend -m second2; s git checkout -q -b topic
		echo t > t.txt; s git add t.txt; s git commit -qm topic; s git checkout -q main; echo m > m.txt; s git add m.txt; s git commit -qm m
		s git merge -q --no-edit topic; s git checkout -q topic; s git rebase -q main
		echo d >> a.txt; s git stash -q; s git stash pop -q`)
	if strings.Contains(out, "FAILED") || strings.Count(out, "ok: ") != 13 {
		t.Errorf("ordinary git work:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(e.work, "hook-ran")); err != nil {
		t.Error("the existing pre-commit hook did not run")
	}
}

// 1.2: a symlink cannot be covered and is named; a listed path that is absent can be created.
func TestSymlinkIsNamedAsNotGuarded(t *testing.T) {
	e, spec, run := hotSession(t, func(s *Spec) {
		guardRepo(t, s.Workdir)
		os.Rename(filepath.Join(s.Workdir, ".git/hooks"), filepath.Join(s.Workdir, "real-hooks"))
		os.Symlink("../real-hooks", filepath.Join(s.Workdir, ".git/hooks"))
	})
	st, err := Query(e.base, spec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(st.Warnings, "\n"); !strings.Contains(w, ".git/hooks is not guarded: it is a symlink") {
		t.Errorf("warnings: %q", w)
	}
	if out := run("echo x > .husky && echo made=ok"); line(out, "made") != "ok" {
		t.Errorf("an absent listed path cannot be created: %s", out)
	}
	// the same for a directory mounted later, and its answer names the link
	d := extraDir(t, e, "linked", nil)
	guardRepo(t, d)
	os.RemoveAll(filepath.Join(d, ".claude"))
	os.Symlink("/etc", filepath.Join(d, ".claude"))
	mi, err := AddMount(e.base, spec.ID, d, "", false)
	if err != nil || len(mi.Notes) != 1 || !strings.Contains(mi.Notes[0], ".claude is not guarded") {
		t.Errorf("%+v %v", mi, err)
	}
	if out := run("(echo x > /workspaces/linked/.git/config) 2>/dev/null || echo cfg=refused"); line(out, "cfg") != "refused" {
		t.Errorf("a directory mounted later is not guarded: %s", out)
	}
}

func TestGuardSettings(t *testing.T) {
	e, spec, run := hotSession(t, func(s *Spec) {
		guardRepo(t, s.Workdir)
		os.WriteFile(filepath.Join(s.Workdir, "deploy.sh"), []byte("x\n"), 0o755)
		s.GuardFiles, s.GuardOpen = []string{"deploy.sh", ".envrc", "absent/file"}, []string{".envrc", ".vscode"}
	})
	out := run("(echo y > deploy.sh) 2>/dev/null || echo files=refused; echo y > .envrc && echo open=ok; touch .vscode/n && echo dir=ok")
	if line(out, "files") != "refused" || line(out, "open") != "ok" || line(out, "dir") != "ok" {
		t.Errorf("%s", out)
	}
	st, _ := Query(e.base, spec.ID)
	if got := strings.Join(st.Guard.Opened, " "); got != "/workspaces/proj/.envrc /workspaces/proj/.vscode" {
		t.Errorf("opened: %q", got)
	}
}

// 1.4: git and most editors replace a file by renaming a new one over it, which drops the layer in the session.
func TestGuardIsPutBackAfterAHostChange(t *testing.T) {
	var git func(...string) string
	e, spec, run := hotSession(t, func(s *Spec) { git = guardRepo(t, s.Workdir) })
	guarded := func(what, path string) {
		t.Helper()
		eventually(t, what, func() bool {
			return line(run("(echo '# x' >> "+path+") 2>/dev/null && echo w=open || echo w=refused"), "w") == "refused"
		})
	}
	has := func(dst string) bool {
		st, err := Query(e.base, spec.ID)
		return err == nil && strings.Contains(" "+strings.Join(st.Guard.Guarded, " ")+" ", " "+dst+" ")
	}
	p := func(s string) string { return filepath.Join(e.work, s) }

	git("config", "x.y", "z")
	guarded("the layer on .git/config after git config", ".git/config")
	if b, _ := os.ReadFile(p(".git/config")); !strings.Contains(string(b), "y = z") {
		t.Errorf("the host's change is lost: %s", b)
	}

	os.Rename(p(".envrc"), p(".envrc~")) // an editor that keeps a backup: the layer moves with the old file
	os.WriteFile(p(".envrc"), []byte("new\n"), 0o644)
	guarded("the layer on .envrc after a backup rename", ".envrc")
	if out := run("echo x >> .envrc~ && echo backup=ok"); line(out, "backup") != "ok" {
		t.Errorf("the backup kept the layer: %s", out)
	}

	os.Remove(p(".mcp.json"))
	eventually(t, "status to name the removed file", func() bool {
		st, err := Query(e.base, spec.ID)
		return err == nil && strings.Contains(strings.Join(st.Guard.Missing, " "), ".mcp.json")
	})
	os.WriteFile(p(".mcp.json"), []byte("{}\n"), 0o644)
	guarded("the layer on a file that was deleted and written again", ".mcp.json")

	os.Rename(p(".git"), p("old-git")) // the whole repository replaced
	if out, err := exec.Command("cp", "-a", p("old-git"), p(".git")).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	eventually(t, "the layers of a replaced .git", func() bool { return has("/workspaces/proj/.git/hooks") })
	guarded("a replaced .git", ".git/config")
	guarded("hooks of a replaced .git", ".git/hooks/pre-commit")
	if out := run("mv .git away 2>/dev/null && echo mv=moved || echo mv=refused"); line(out, "mv") != "refused" {
		t.Errorf("%s", out)
	}

	os.RemoveAll(p(".isolait")) // the mask on isolait's own directory
	os.MkdirAll(p(".isolait"), 0o755)
	os.WriteFile(p(".isolait/config"), []byte("secret=1\n"), 0o644)
	eventually(t, "the .isolait mask", func() bool { return line(run("echo n=$(ls -A .isolait | wc -l)"), "n") == "0" })

	// the plan is right afterwards: another mount passes the check
	if _, err := AddMount(e.base, spec.ID, extraDir(t, e, "after", nil), "", false); err != nil {
		t.Error(err)
	}
	time.Sleep(50 * time.Millisecond)
}

// 1.5: mount, unmount and mount again; a failed mount leaves neither mounts nor plan entries.
func TestGuardedRepositoryMountsAgain(t *testing.T) {
	e, spec, run := hotSession(t, nil)
	d := extraDir(t, e, "again", nil)
	guardRepo(t, d)
	for i := 0; i < 2; i++ {
		if _, err := AddMount(e.base, spec.ID, d, "", false); err != nil {
			t.Fatal(err)
		}
		if out := run("(echo x > /workspaces/again/.git/config) 2>/dev/null || echo w=refused"); line(out, "w") != "refused" {
			t.Errorf("round %d: %s", i, out)
		}
		if err := RemoveMount(e.base, spec.ID, "again", false); err != nil {
			t.Fatal(err)
		}
		if st, _ := Query(e.base, spec.ID); len(st.Mounts) != 1 || strings.Contains(strings.Join(st.Guard.Guarded, " "), "again") {
			t.Errorf("left behind: %+v %+v", st.Mounts, st.Guard)
		}
	}
	e2, spec2, _ := hotSession(t, func(s *Spec) { s.RogueMount = true })
	d2 := extraDir(t, e2, "again", nil)
	guardRepo(t, d2)
	if _, err := AddMount(e2.base, spec2.ID, d2, "", false); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("%v", err)
	}
	if st, _ := Query(e2.base, spec2.ID); len(st.Mounts) != 1 || strings.Contains(strings.Join(st.Guard.Guarded, " "), "again") {
		t.Errorf("a rolled-back mount left entries: %+v %+v", st.Mounts, st.Guard)
	}
}

// 2.1: opening and guarding one path at runtime.
func TestAllowAndDenyWrite(t *testing.T) {
	e, spec, run := hotSession(t, func(s *Spec) {
		guardRepo(t, s.Workdir)
		os.Symlink("a.txt", filepath.Join(s.Workdir, "link"))
	})
	set := func(allow bool, p, want string) {
		t.Helper()
		got, err := SetWrite(e.base, spec.ID, allow, p, "", false)
		if want == "" && err != nil {
			t.Errorf("allow=%v %s: %v", allow, p, err)
		} else if want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("allow=%v %s: got %+v %v, want an error with %q", allow, p, got, err, want)
		}
	}
	try := `git config a.b c 2>/dev/null && echo cfg=ok || echo cfg=refused; (echo x > .git/hooks/x) 2>/dev/null && echo hook=ok || echo hook=refused`
	check := func(cfg string) {
		t.Helper()
		if out := run(try); line(out, "cfg") != cfg || line(out, "hook") != "refused" {
			t.Errorf("want config %s, hooks refused:\n%s", cfg, out)
		}
	}
	check("refused")
	set(true, ".git/config", "")
	check("ok")
	already := func(allow bool, p string) {
		t.Helper()
		if c, err := SetWrite(e.base, spec.ID, allow, p, "", false); err != nil || !c.Already {
			t.Errorf("%v %s holds already: %+v, %v", allow, p, c, err)
		}
	}
	already(true, ".git/config")
	set(false, "/workspaces/proj/.git/config", "")
	check("refused")
	already(false, ".git/config")
	check("refused")

	set(true, ".git", "cannot be opened as a whole")
	set(true, ".claude", "cannot be opened as a whole")
	already(true, "a.txt")
	set(true, "link", "symlink")
	set(false, ".isolait", "stays hidden")
	set(true, "nope", "does not exist")
	set(true, ".vscode/tasks.json", "as part of /workspaces/proj/.vscode")
	set(true, ".isolait", "stays hidden")
	set(true, "/etc/passwd", "not a path inside a mounted directory")
	set(true, "../../etc", "not a path inside a mounted directory")
	set(false, "nope", "does not exist")
	set(false, "link", "symlink")
	set(false, ".git", "holds guarded paths")
	already(false, ".vscode/tasks.json")
	set(false, ".vscode/nope", "does not exist")

	set(false, "libs/sub/a.txt", "") // another path, with the directories above it
	if out := run("(echo x > libs/sub/a.txt) 2>/dev/null || echo f=refused; mv libs l2 2>/dev/null || echo d=refused; echo x > libs/n && echo n=ok"); line(out, "f") != "refused" || line(out, "d") != "refused" || line(out, "n") != "ok" {
		t.Errorf("%s", out)
	}
	st, _ := Query(e.base, spec.ID)
	if len(st.Guard.Opened) != 0 || !strings.Contains(strings.Join(st.Guard.Guarded, " "), "libs/sub/a.txt") {
		t.Errorf("%+v", st.Guard)
	}

	e2, spec2, run2 := hotSession(t, func(s *Spec) { guardRepo(t, s.Workdir); s.RogueMount = true })
	for _, c := range []struct {
		allow bool
		p     string
	}{{true, ".git/config"}, {false, "a.txt"}} {
		if _, err := SetWrite(e2.base, spec2.ID, c.allow, c.p, "", false); err == nil || !strings.Contains(err.Error(), "rolled back") {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if out := run2(try + "; echo x >> a.txt && echo a=ok"); line(out, "cfg") != "refused" || line(out, "a") != "ok" {
		t.Errorf("not rolled back:\n%s", out)
	}
}
