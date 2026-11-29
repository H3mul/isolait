package daemon

import (
	"reflect"
	"testing"

	"github.com/H3mul/isolait/internal/config"
)

// The engine's command line carries the whole policy and nothing else; an unset level is left to the engine's default.
func TestEgressArgsCarryThePolicy(t *testing.T) {
	got := egressArgs(config.EgressConfig{Level: "safe", Allow: []string{"a.example", "203.0.113.0/24"}, Deny: []string{"*.bad.example"}, WildcardsOK: []string{"*.github.io"}})
	want := []string{"--egress", "safe", "--egress-allow", "a.example", "--egress-allow", "203.0.113.0/24",
		"--egress-deny", "*.bad.example", "--egress-wildcards-ok", "*.github.io"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("args %v, want %v", got, want)
	}
	if args := egressArgs(config.EgressConfig{}); len(args) != 0 {
		t.Errorf("an empty policy passes %v: the engine's default applies", args)
	}
}
