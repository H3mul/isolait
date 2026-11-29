package cli

import (
	"bytes"
	"strings"
	"testing"
)

// `allow egress` and `deny egress` without an argument print their help and change nothing (no session is needed).
func TestAllowAndDenyEgressWithoutArgumentsPrintHelp(t *testing.T) {
	d, _ := testDeps(t)
	for _, root := range []string{"allow", "deny"} {
		var cmd = allowCmd(d)
		if root == "deny" {
			cmd = denyCmd(d)
		}
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"egress"})
		if err := cmd.Execute(); err != nil {
			t.Errorf("%s egress with no argument: %v", root, err)
		}
		if !strings.Contains(out.String(), root+" egress") || !strings.Contains(out.String(), "Usage:") {
			t.Errorf("%s egress with no argument printed %q, want its help", root, out.String())
		}
	}
}
