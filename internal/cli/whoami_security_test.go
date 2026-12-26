//go:build security

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// agent-awareness 2.1 to 2.3: the agent asks, the user grants, the agent asks again.
func TestWhoami(t *testing.T) {
	e := newE2E(t)
	gitProject(t, e.proj)
	agent := filepath.Join(filepath.Dir(e.bin), "claude") // an agent outside the system directories, which has a link of its own
	os.WriteFile(agent, []byte("#!/bin/sh\nexec sh \"$@\"\n"), 0o755)

	if out, err := e.plain("whoami"); exitOf(err) != 2 || !strings.Contains(out, "not inside an isolait session") {
		t.Errorf("on the host: %v %s", err, out)
	}
	if out, err := e.plain("start", "-d", "--no-review", "claude"); err != nil {
		t.Fatal(err, out)
	}
	list, _ := e.plain("list")
	sid := sidRe.FindString(list)
	in := func(want int, script string, parts ...string) {
		t.Helper()
		p := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", script)
		code := p.exitCode()
		out := strings.ReplaceAll(p.shown.String(), "\r", "")
		if code != want {
			t.Errorf("%s: exit %d, want %d\n%s", script, code, want, out)
		}
		for _, x := range parts {
			if !strings.Contains(out, x) {
				t.Errorf("%s: want %q in\n%s", script, x, out)
			}
		}
	}
	in(0, "command -v isolait && command -v claude", "/isolait/bin/isolait", "/isolait/bin/claude")
	in(0, "isolait whoami", "session", sid, "mount", "/workspaces/api rw", ".git/config", "ports", "level tool")
	in(0, "isolait whoami --json", `"schema": 1`)
	in(1, "isolait whoami check port 39100", "not granted", `after Ctrl-\ and a colon:  allow port 39100`, "isolait allow port 39100 --sid "+sid)
	in(1, "isolait whoami check path .git/config", "can be read", "allow write /workspaces/api/.git/config")
	in(0, "isolait whoami check path a.txt", "granted")
	in(1, "isolait whoami check --json host nope.example", `"granted": false`, `"fix": "allow egress host:nope.example"`, `"terminal": "isolait allow egress host:nope.example --sid `+sid)
	in(0, "isolait whoami check", "Examples:")
	in(2, "isolait whoami check port", "cannot say")
	in(2, "isolait whoami check --nonsense port 1", "cannot say")
	in(2, "ISOLAIT_ENV=/nowhere isolait whoami check port 1", "cannot say")

	for _, kv := range e.env { // the prompt runs in this process: give it the test's directories
		if k, v, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "XDG_") {
			t.Setenv(k, v)
		}
	}
	prompt := promptRunner(realDeps(), sid)
	if out := prompt("whoami check port 39100"); !strings.Contains(out, "not granted") || !strings.Contains(out, "allow port 39100") {
		t.Errorf("prompt: %s", out)
	}
	if out := prompt("allow port 39100"); !strings.Contains(out, "39100") {
		t.Errorf("allow: %s", out)
	}
	if out := prompt("whoami check port 39100"); !strings.HasPrefix(out, "granted") {
		t.Errorf("prompt after the grant: %s", out)
	}
	in(0, "sleep 1; isolait whoami check port 39100", "granted: 39100")
	if out := prompt("whoami"); !strings.Contains(out, "39100") || strings.Contains(out, e.proj) {
		t.Errorf("prompt: %s", out)
	}
}

func exitOf(err error) int {
	if x, ok := err.(*exec.ExitError); ok {
		return x.ExitCode()
	}
	return 0
}
