//go:build security

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// workspace-review 1.1, 1.5: the review through the real binary: the first start records, the exit line and status
// count, --done accepts, a skipped record is said, and a mounted project is recorded too.
func TestReviewWorkflow(t *testing.T) {
	e := newE2E(t)
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	mk := func(dir string) string {
		os.MkdirAll(dir, 0o755)
		git(dir, "init", "-q")
		os.WriteFile(filepath.Join(dir, "a.txt"), []byte("one\n"), 0o644)
		git(dir, "add", ".")
		git(dir, "commit", "-qm", "first")
		return dir
	}
	run := func(want string, args ...string) string {
		t.Helper()
		out, err := e.plain(args...)
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("isolait %s: %v, want %q in:\n%s", strings.Join(args, " "), err, want, out)
		}
		return out
	}
	if out, err := e.plain("review"); err == nil || !strings.Contains(out, "no session has run") {
		t.Errorf("review before any session: %v %s", err, out)
	}
	p := e.onPTY("start", "sh")
	p.waitFor("is not tracked by git")
	p.type_("exit\r")
	p.exitCode()

	mk(e.proj)
	p = e.onPTY("start", "sh")
	p.waitFor("recording the project's present state")
	p.type_("echo two >> a.txt; echo x > new.sh; exit\r")
	p.waitFor("review /workspaces/api: 2 changed files in 1 sessions")
	p.exitCode()
	run("+two", "review")
	run("reviewed: the state shown at", "review", "--done")
	run("0 changed files", "review")

	run("", "start", "-d", "sh")
	sid := sidRe.FindString(run("detached", "list"))
	run("review      /workspaces/api: nothing changed since the last review", "status", sid)
	lib := mk(filepath.Join(filepath.Dir(e.proj), "lib"))
	run("recording the project's present state", "--sid", sid, "mount", lib)
	x := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", "echo y > /workspaces/lib/evil; echo written")
	x.waitFor("written")
	x.exitCode()
	run("review      /workspaces/lib: 1 changed files", "status", sid)
	run("A evil", "review", lib)
	run("", "stop", sid)

	skip := mk(filepath.Join(filepath.Dir(e.proj), "skip"))
	e.proj = skip
	run("skipped with --no-review", "start", "-d", "--no-review", "sh")
	run("nothing in this project was ever reviewed", "review")
}
