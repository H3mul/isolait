//go:build security

package daemon

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/attach"
)

// agent-awareness 1.3, 2.1, 3.1: the files in a real session: current within a second, never half written, read-only.
func TestAgentEnvironmentInASession(t *testing.T) {
	e, spec, run := hotSession(t, nil)
	out := run(`echo "vars=$ISOLAIT $ISOLAIT_SESSION $ISOLAIT_ENV"; echo "files=$(ls /isolait/env | tr '\n' ' ')"; echo "which=$(command -v isolait)"
echo "claude=$(cat /etc/claude-code/CLAUDE.md | head -1)"; echo "open=$(cat /etc/opencode/opencode.json)"; echo "home=$(find ~ -newer /proc/1 -name '*.md' | wc -l)"
for f in /isolait/env/policy.json /isolait/env/new /etc/claude-code/CLAUDE.md /etc/claude-code/managed-settings.json /etc/opencode/opencode.json /etc/opencode/new; do ( : > $f ) 2>/dev/null && echo "wrote $f"; done
rm -f /isolait/env/README 2>/dev/null && echo "wrote README"; mv /isolait/env /isolait/x 2>/dev/null && echo "wrote dir"; mv /etc/claude-code /etc/x 2>/dev/null && echo "wrote notes"; true`)
	for key, want := range map[string]string{"vars": "1 " + spec.ID + " /isolait/env", "files": "AGENTS.md README REQUESTS.md denied.json policy.json", "which": "/isolait/bin/isolait",
		"claude": "# You are in an isolait sandbox", "home": "0"} {
		if got := strings.TrimSpace(line(out, key)); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	if !strings.Contains(out, "/isolait/env/AGENTS.md") || strings.Contains(out, "wrote ") {
		t.Errorf("the notes are missing, or something could be written:\n%s", out)
	}

	// a reader in a loop, while the policy changes often
	c, raw, r := dialAttach(t, e, spec.ID, attach.HelloMsg{Mode: attach.ModeExec, Term: "xterm", Cols: 200, Rows: 50, Argv: []string{"bash", "-c",
		`echo go; bad=0; n=0; end=$((SECONDS+4)); while [ $SECONDS -lt $end ]; do s=$(</isolait/env/policy.json) || bad=$((bad+1)); [[ $s == "{"*"}" ]] || bad=$((bad+1)); n=$((n+1)); done; echo "loop=$bad $((n>100))"; echo end-loop`}})
	if !r.OK {
		t.Fatal(r)
	}
	seen := readUntil(t, c, raw, "go")
	for i := 0; i < 10; i++ {
		if _, err := AllowPorts(e.base, spec.ID, "39000"); err != nil {
			t.Fatal(err)
		}
		if _, err := DenyPorts(e.base, spec.ID, "39000"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got := line(seen+readUntil(t, c, raw, "end-loop"), "loop"); got != "0 1" {
		t.Errorf("a reader saw a partial or missing file: %q", got)
	}

	if _, err := AllowPorts(e.base, spec.ID, "39001"); err != nil {
		t.Fatal(err)
	}
	if out := run(`sleep 0.9; grep -c '"39001"' /isolait/env/policy.json | sed s/^/port=/`); line(out, "port") != "1" {
		t.Errorf("a grant is not shown within a second:\n%s", out)
	}
	if out := run(`getent hosts refused.example.com; sleep 1.9; cat /isolait/env/denied.json`); !strings.Contains(out, `"allow egress host:refused.example.com"`) {
		t.Errorf("a refused name is not shown within two seconds:\n%s", out)
	}
	src := filepath.Dir(e.work)
	if out := run(`cat /isolait/env/*`); strings.Contains(out, src) || strings.Contains(out, "s3cret") {
		t.Errorf("the files name the host:\n%s", out)
	}
}

func TestAgentNotesOff(t *testing.T) {
	_, _, run := hotSession(t, func(s *Spec) { s.NoAgentNotes = true })
	if out := run(`ls -d /etc/claude-code /etc/opencode 2>/dev/null; echo "env=$(ls /isolait/env | wc -l)"`); strings.Contains(out, "/etc/") || line(out, "env") != "5" {
		t.Errorf("%s", out)
	}
}
