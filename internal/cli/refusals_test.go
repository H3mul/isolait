package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/netd"
)

// status shows each refusal with its count, its reason and the command that would allow it, when there is one.
func TestStatusShowsTheRefusalsWithTheirFix(t *testing.T) {
	var b bytes.Buffer
	refusalLines(&b, []netd.Refusal{
		{Kind: "dns", What: "registry.npmjs.org", Count: 3, Reason: "not in the tool set", Suggest: "isolait allow egress host:registry.npmjs.org"},
		{Kind: "connect", What: "203.0.113.9", Count: 1, Reason: "denied by egress_deny"},
	})
	want := "egress denied  registry.npmjs.org x3 (not in the tool set) -> isolait allow egress host:registry.npmjs.org\n" +
		"egress denied  203.0.113.9 x1 (denied by egress_deny)\n"
	if b.String() != want {
		t.Errorf("status lines:\n%s\nwant:\n%s", b.String(), want)
	}
	if strings.Contains(b.String(), "203.0.113.9 x1 (denied by egress_deny) ->") {
		t.Error("a deny has a command to print")
	}
}
