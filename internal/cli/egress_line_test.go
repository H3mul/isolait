package cli

import (
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/config"
)

// The start line states the effective policy; with a level that reaches nothing it says so and names the fix.
func TestEgressStartLine(t *testing.T) {
	tests := []struct {
		e    config.EgressConfig
		want string
	}{
		{config.EgressConfig{Level: "tool"}, "egress: tool with no endpoints: the sandbox has no network (select a provider with --egress-provider NAME, or use --egress safe; --egress internet opens every public address)"},
		{config.EgressConfig{Level: "safe"}, "egress: safe with no endpoints: the sandbox has no network (select a provider with --egress-provider NAME, or use --egress safe; --egress internet opens every public address)"},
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

// egress-policy 7.2, 7.4: the start says which private addresses are open, which entries open less than they seem to,
// and that a denied name is no barrier at internet and lan.
func TestEgressStartNotes(t *testing.T) {
	tests := []struct {
		level       string
		allow, deny []string
		want        []string // a fragment of each line after the policy line
	}{
		{"tool", []string{"api.example.com", "203.0.114.0/24"}, []string{"x.example"}, nil},
		{"internet", nil, []string{"x.example"}, []string{"a denied name stops only its lookup at internet"}},
		{"lan", nil, []string{"x.example", "y.example"}, []string{"a denied name stops only its lookup at lan"}},
		{"internet", nil, []string{"8.8.8.8"}, nil},
		{"tool", []string{"192.168.1.50", "10.2.0.0/16"}, nil, []string{"private addresses open: 192.168.1.50, 10.2.0.0/16"}},
		{"tool", []string{"0.0.0.0/0"}, nil, []string{"warning: egress_allow 0.0.0.0/0 does not open the private addresses"}},
		{"tool", []string{"169.254.169.254"}, nil, []string{"warning: egress_allow 169.254.169.254 opens nothing: cloud metadata"}},
		{"tool", []string{"127.0.0.1"}, nil, []string{"opens nothing: loopback"}},
	}
	for _, tc := range tests {
		got := egressLines(config.EgressConfig{Level: tc.level, Allow: tc.allow, Deny: tc.deny}, nil)[1:]
		ok := len(got) == len(tc.want)
		for i := 0; ok && i < len(got); i++ {
			ok = strings.Contains(got[i], tc.want[i])
		}
		if !ok {
			t.Errorf("%s allow %v deny %v: %q, want %q", tc.level, tc.allow, tc.deny, got, tc.want)
		}
	}
	if privateMark("10.2.0.0/16") == "" || privateMark("8.8.8.8") != "" || privateMark("169.254.169.254") != "" || privateMark("a.example") != "" {
		t.Error("status marks the wrong entries as private")
	}
}
