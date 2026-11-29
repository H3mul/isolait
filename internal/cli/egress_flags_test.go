package cli

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// The egress flags reach config.Load, and a bad one is refused before anything starts: Load runs before preflight and
// before a session exists, so the rejection needs no sandbox.
func TestStartRefusesABadEgressFlagBeforeAnythingStarts(t *testing.T) {
	d, base := testDeps(t)
	ws := t.TempDir()
	wd, _ := os.Getwd()
	if err := os.Chdir(ws); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	tests := []struct {
		args []string
		want string
	}{
		{[]string{"--egress", "everything"}, `command-line flags: key "egress"`},
		{[]string{"--egress-allow", "https://example.com"}, `command-line flags: key "egress_allow"`},
		{[]string{"--egress-deny", "example.com:443"}, `command-line flags: key "egress_deny"`},
		{[]string{"--egress-allow", "*.pages.dev"}, "egress_allow_wildcards_ok"},
	}
	for _, tc := range tests {
		cmd := startCmd(d)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append(tc.args, "true"))
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want %q", tc.args, err, tc.want)
		}
	}
	if entries, _ := os.ReadDir(base); len(entries) != 0 {
		t.Errorf("a refused start left %d entries in the runtime directory", len(entries))
	}
}
