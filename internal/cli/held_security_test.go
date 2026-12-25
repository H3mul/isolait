//go:build security

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// workspace-review 2.2, 2.3 through the real binary: a held folder is named, let out only after a yes, and forgotten.
func TestHeldFolderWorkflow(t *testing.T) {
	e := newE2E(t)
	os.WriteFile(filepath.Join(e.proj, ".gitignore"), []byte("dist/\n"), 0o644)
	if out, err := exec.Command("git", "-C", e.proj, "init", "-q").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	built := filepath.Join(e.proj, "dist", "app")
	absent := func(when string) {
		t.Helper()
		if _, err := os.Lstat(built); err == nil {
			t.Errorf("the file is on the host %s", when)
		}
	}
	run := func(ok bool, want string, args ...string) {
		t.Helper()
		out, err := e.plain(args...)
		if (err == nil) != ok || !strings.Contains(out, want) {
			t.Errorf("isolait %s: %v, want %q in:\n%s", strings.Join(args, " "), err, want, out)
		}
	}
	run(true, "held in the sandbox, not on the host: /workspaces/api/dist", "start", "-d", "sh")
	run(true, "held        /workspaces/api/dist", "status")
	x := e.onPTY("exec", "--", "sh", "-c", "echo built > dist/app; echo written")
	x.waitFor("written")
	x.exitCode()
	absent("before it was let out")
	run(true, "dist/: held in the sandbox, what was written there is not on the host", "review")
	run(false, "re-run with --yes", "allow", "write", "dist")
	absent("without a terminal to ask on")
	x = e.onPTY("allow", "write", "dist")
	x.waitFor("1 files added, 0 replaced, 0 deleted")
	x.waitFor("[y/N]")
	x.type_("n\r")
	x.waitFor("nothing was copied")
	x.exitCode()
	absent("after a no")
	run(false, "stop it first", "workspace", "forget", "--yes", e.proj)
	x = e.onPTY("allow", "write", "dist")
	x.waitFor("[y/N]")
	x.type_("y\r")
	x.waitFor("the host's own folder now")
	x.exitCode()
	if b, _ := os.ReadFile(built); string(b) != "built\n" {
		t.Errorf("after a yes the host has %q", b)
	}
	run(true, "is held in session", "deny", "write", "dist")
	run(true, "", "stop")
	run(true, "HELD FOLDERS", "workspace", "list")
	run(true, e.proj, "workspace", "list")
	run(false, "re-run with --yes", "workspace", "forget", e.proj)
	run(true, "forgot", "workspace", "forget", "--yes", e.proj)
	run(false, "keeps nothing about", "workspace", "forget", e.proj)
}
