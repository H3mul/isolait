package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/config"
)

func workspaceWith(t *testing.T, body string) (config.Paths, string) {
	t.Helper()
	root := t.TempDir()
	p := config.Paths{GlobalDir: filepath.Join(root, "cfg"), StateDir: filepath.Join(root, "state")}
	ws := filepath.Join(root, "ws")
	if err := os.MkdirAll(filepath.Join(ws, ".isolait"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".isolait", "config"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p, ws
}

// The reviewer sees the security-relevant keys in a block after the file and before the trust is recorded; a key
// that cannot change what the sandbox reaches is not listed.
func TestTrustPrintsTheSecurityKeysBeforeTrusting(t *testing.T) {
	body := "max_port_range = 33\negress = \"safe\"\negress_allow = [\"api.example\"]\negress_deny = [\"bad.example\"]\n" +
		"profile = \"work\"\ntools = [\"/opt/x\"]\nenv = [\"HOME_X\"]\n"
	p, ws := workspaceWith(t, body)
	out, err := runTrust(t, p, ws)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`> egress        "safe"`, `> egress_allow  [api.example]`, `> egress_deny   [bad.example]`, `> profile       "work"`, "> tools", "> env"} {
		if !strings.Contains(out, want) {
			t.Errorf("the security block lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "> max_port_range") {
		t.Errorf("a key that is not security-relevant is in the block:\n%s", out)
	}
	block := strings.Index(out, "> security-relevant")
	if block < 0 || block > strings.Index(out, "trusted sha256:") {
		t.Errorf("the block comes after the trust was recorded:\n%s", out)
	}
	if !strings.Contains(out, body) {
		t.Error("the file itself is not printed")
	}
}

func TestTrustSaysWhenNoSecurityKeyIsSet(t *testing.T) {
	p, ws := workspaceWith(t, "max_port_range = 33\n")
	out, err := runTrust(t, p, ws)
	if err != nil || !strings.Contains(out, "none set") {
		t.Errorf("%v: %s", err, out)
	}
}

// trust refuses a file the loader would refuse, and records nothing for it.
func TestTrustRefusesWorkspaceLanAndRecordsNothing(t *testing.T) {
	p, ws := workspaceWith(t, "egress = \"lan\"\n")
	out, err := runTrust(t, p, ws)
	if err == nil || !strings.Contains(err.Error(), `key "egress"`) {
		t.Fatalf("trust accepted lan in a workspace config: %v", err)
	}
	if strings.Contains(out, "trusted sha256") {
		t.Error("a refused file was trusted")
	}
}
