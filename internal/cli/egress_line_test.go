package cli

import (
	"testing"

	"github.com/H3mul/isolait/internal/config"
)

// The start line states the effective policy; with a level that reaches nothing it says so and names the fix.
func TestEgressStartLine(t *testing.T) {
	tests := []struct {
		e    config.EgressConfig
		want string
	}{
		{config.EgressConfig{Level: "tool"}, "egress: tool with no endpoints: the sandbox has no network (allow a host with --egress-allow NAME, or use --egress internet)"},
		{config.EgressConfig{Level: "safe"}, "egress: safe with no endpoints: the sandbox has no network (allow a host with --egress-allow NAME, or use --egress internet)"},
		{config.EgressConfig{Level: "tool", Allow: []string{"api.example.com"}}, "egress: tool + 1 allowed, 0 denied"},
		{config.EgressConfig{Level: "tool", Allow: []string{"a", "b"}, Deny: []string{"c"}}, "egress: tool + 2 allowed, 1 denied"},
		{config.EgressConfig{Level: "internet"}, "egress: internet + 0 allowed, 0 denied"},
		{config.EgressConfig{Level: "lan", Deny: []string{"x"}}, "egress: lan + 0 allowed, 1 denied"},
	}
	for _, tc := range tests {
		if got := egressLine(tc.e); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.e, got, tc.want)
		}
	}
}
