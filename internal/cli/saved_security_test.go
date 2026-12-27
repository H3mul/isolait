//go:build security

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/config"
)

// saved-changes 1.1, 1.2, 1.4 and 1.5 with real sessions.
func TestSavedChangesInRealSessions(t *testing.T) {
	e, sid, in := toolTestbed(t, "")
	lib, gone := e.at("lib"), e.at("gone")
	os.Mkdir(lib, 0o755)
	run := func(args ...string) string {
		t.Helper()
		out, err := e.plain(args...)
		if err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
		return out
	}
	start := func() (id, out string) {
		t.Helper()
		out = run("start", "-d", "--no-review", "sh")
		list, _ := e.plain("list")
		return sidRe.FindString(list), out
	}

	// nothing in the sandbox can save, or write where it is kept
	if out, code := in("isolait allow port 40100 --save"); code == 0 {
		t.Errorf("saved from inside: %s", out)
	}
	run("allow", "port", "40100", "--save", "--sid", sid)
	run("mount", "--ro", lib, "--save", "--sid", sid)
	run("allow", "write", "build", "--yes", "--save", "--sid", sid)
	run("allow", "tool", "mytool", "--direct", "--save", "--sid", sid)
	run("allow", "egress", "host:kept.example", "--save", "--sid", sid)
	run("allow", "port", "40200", "--sid", sid)
	saved, _, err := config.SavedPath(e.at("cfg/isolait"), e.proj)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(saved)
	if err != nil || strings.Contains(string(b), "MADEUP") {
		t.Fatalf("saved file: %v %s", err, b)
	}
	if out := run("stop", sid); !strings.Contains(out, "ports = ['40200']") && !strings.Contains(out, "ports = [40200]") || strings.Contains(out, "kept.example") || strings.Contains(out, "tool.example") || strings.Contains(out, "MADEUP") || strings.Contains(out, "tool_access") {
		t.Errorf("the list at the end: %s", out)
	}

	id, out := start()
	for _, w := range []string{"saved for this project", "40100", "lib", "build", "mytool: direct, the agent has your credential"} {
		if !strings.Contains(out, w) {
			t.Errorf("the start does not say %q: %s", w, out)
		}
	}
	if strings.Contains(out, "40200") {
		t.Errorf("the list was shown twice: %s", out)
	}
	st := run("status", id)
	for _, w := range []string{"ports       40100\n", "/workspaces/lib", "allow     kept.example", "mytool: direct", "opened      /workspaces/api/build"} {
		if !strings.Contains(st, w) {
			t.Errorf("not there at the next start: %q in %s", w, st)
		}
	}
	// nothing changed: nothing is listed. A saved thing that is closed without --save stays saved
	if out := run("stop", id); strings.Contains(out, "not saved") {
		t.Errorf("a list without a change: %s", out)
	}

	// ends where nobody sees it: the next start shows it, once; a directory that is gone or protected does not stop the start
	run("start", "-d", "--no-review", "sh", "-c", "while [ ! -e a.stop ]; do sleep 0.1; done")
	list, _ := e.plain("list")
	last := sidRe.FindString(list)
	run("allow", "port", "40300", "--sid", last)
	run("deny", "tool", "mytool", "--save", "--sid", last)
	os.WriteFile(filepath.Join(e.proj, "a.stop"), nil, 0o644)
	e.waitNoSessions()
	file := filepath.Join(filepath.Dir(saved), "config")
	os.WriteFile(file, []byte(config.Line("path", e.proj)+"\nmounts = [{ path = \""+gone+"\" }, { path = \""+e.at("cfg")+"\" }]\n"), 0o644)
	id, out = start()
	if !strings.Contains(out, "session "+last) || !strings.Contains(out, "40300") {
		t.Errorf("the start does not list what the last session lost: %s", out)
	}
	if !strings.Contains(out, "gone is not mounted") || !strings.Contains(out, "cfg is not mounted") {
		t.Errorf("no warning for the directories: %s", out)
	}
	if st := run("status", id); strings.Contains(st, "mytool") {
		t.Errorf("the tool is still there: %s", st)
	}
	run("allow", "port", "40400", "--sid", id)
	if out := run("kill-server"); !strings.Contains(out, "40400") || strings.Contains(out, "40300") {
		t.Errorf("kill-server: %s", out)
	}

	// the agent exits in an attached terminal
	p := e.onPTY("start", "--no-review", "sh", "-c", "read x")
	p.waitFor("\x1b[?2004h") // the agent has the terminal
	for i := 0; i < 100; i++ {
		if out, _ := e.plain("allow", "port", "40500"); strings.Contains(out, "opened") {
			break
		}
	}
	p.type_("\r")
	p.waitFor("40500")
	p.waitFor("isolait workspace edit")
	p.exitCode()
	if _, out := start(); strings.Contains(out, "40500") {
		t.Errorf("shown twice: %s", out)
	}
	if out := run("workspace", "list"); !strings.Contains(out, saved) {
		t.Errorf("workspace list: %s", out)
	}
	run("workspace", "saved", "--clear")
	if out := run("workspace", "saved"); !strings.Contains(out, "nothing is saved") {
		t.Errorf("after --clear: %s", out)
	}
}
