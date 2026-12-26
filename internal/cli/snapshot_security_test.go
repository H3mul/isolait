//go:build security

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// workspace-snapshots 1.4: the agent deletes an uncommitted file and .git, and both come back.
func TestDeletedWorkComesBack(t *testing.T) {
	e := newE2E(t)
	gitProject(t, e.proj)
	run := func(want string, args ...string) string {
		t.Helper()
		out, err := e.plain(args...)
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("isolait %s: %v, want %q in:\n%s", strings.Join(args, " "), err, want, out)
		}
		return out
	}
	os.WriteFile(filepath.Join(e.proj, "notes.txt"), []byte("not committed\n"), 0o644)
	p := e.onPTY("start", "sh")
	p.waitFor("snapshot: saved,")
	p.type_("rm -rf .git notes.txt a.txt; ls -A | wc -l; ls / /isolait ~ | grep -c snapshots; exit\r")
	p.exitCode()
	for _, f := range []string{"notes.txt", ".git/HEAD", ".git/objects"} { // the guarded files in .git are left
		if _, err := os.Lstat(filepath.Join(e.proj, f)); err == nil {
			t.Fatalf("%s is still there: the test proves nothing", f)
		}
	}
	id := regexp.MustCompile(`\d{8}-\d{6}`).FindString(run("main", "workspace", "snapshots"))
	if out, err := e.plain("workspace", "restore", id, e.proj); err == nil || !strings.Contains(out, "new directory") {
		t.Errorf("restored over the project: %v %s", err, out)
	}
	back := filepath.Join(filepath.Dir(e.proj), "back")
	run("restored", "workspace", "restore", id, back)
	if b, _ := os.ReadFile(filepath.Join(back, "notes.txt")); string(b) != "not committed\n" {
		t.Errorf("notes.txt: %q", b)
	}
	if out, err := exec.Command("git", "-C", back, "log", "--format=%s").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "first" {
		t.Errorf("commits: %v %s", err, out)
	}

	// a project that is mounted later is saved too, and forget deletes the snapshots
	run("", "start", "-d", "--no-review", "sh")
	sid := sidRe.FindString(run("detached", "list"))
	lib := filepath.Join(filepath.Dir(e.proj), "lib")
	gitProject(t, lib)
	run("snapshot: saved,", "--sid", sid, "mount", lib)
	run("SNAPSHOTS", "workspace", "list")
	run("", "stop", sid)
	run("snapshots  ", "workspace", "forget", "--yes", lib)
	if out, err := e.plain("workspace", "snapshots", lib); err == nil {
		t.Errorf("snapshots survive forget: %s", out)
	}
}
