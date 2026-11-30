package netd

import (
	"io"
	"strings"
	"testing"
)

// NewSettings is the one place the engine's policy is built from text: the daemon's arguments and the engine's own
// flags both pass through it, so a bad value fails here whichever side wrote it.
func TestNewSettingsValidatesEveryValue(t *testing.T) {
	s, err := NewSettings("", nil, nil, nil, nil)
	if err != nil || s.Level != LevelTool || len(s.Allow) != 0 {
		t.Fatalf("the empty policy: %+v %v", s, err)
	}
	s, err = NewSettings("safe", []string{"api.example.com", "203.0.113.7"}, []string{"*.bad.example"}, nil, nil)
	if err != nil || s.Level != LevelSafe || len(s.Allow) != 2 || len(s.Deny) != 1 {
		t.Errorf("a valid policy: %+v %v", s, err)
	}
	bad := []struct {
		level string
		allow []string
		deny  []string
		ok    []string
		want  string
	}{
		{"everything", nil, nil, nil, "not an egress level"},
		{"tool", []string{"https://x.example"}, nil, nil, "schemes"},
		{"tool", nil, []string{"x.example:443"}, nil, "port rules"},
		{"tool", []string{"*.github.io"}, nil, nil, "egress_allow"},
		{"tool", []string{"*.github.io"}, nil, []string{"*.pages.dev"}, "egress_allow"},
	}
	for _, tc := range bad {
		if _, err := NewSettings(tc.level, tc.allow, tc.deny, tc.ok, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q %v %v: %v, want %q", tc.level, tc.allow, tc.deny, err, tc.want)
		}
	}
	if _, err := NewSettings("tool", []string{"*.github.io"}, nil, []string{"*.github.io"}, nil); err != nil {
		t.Errorf("an accepted user-content wildcard was refused: %v", err)
	}
}

// The engine refuses a bad policy before it touches a namespace: the check runs on the command line alone, so the
// test needs no sandbox and no privilege.
func TestEngineRefusesABadPolicyBeforeAnythingElse(t *testing.T) {
	var stderr strings.Builder
	err := Main([]string{"--egress", "everything"}, strings.NewReader(""), &stderr)
	if err == nil || !strings.Contains(err.Error(), "the egress policy") {
		t.Errorf("a bad level: %v", err)
	}
	err = Main([]string{"--egress", "tool", "--egress-allow", "example.com:8443"}, io.Reader(strings.NewReader("")), &stderr)
	if err == nil || !strings.Contains(err.Error(), "port rules") {
		t.Errorf("a bad entry: %v", err)
	}
}

// The tool set's names are host names only, validated like any other entry.
func TestNewSettingsNamesAreHostNames(t *testing.T) {
	s, err := NewSettings("tool", nil, nil, nil, []string{"api.anthropic.com", "*.npmjs.example"})
	if err != nil || len(s.Names) != 2 || !s.Names[1].Wild {
		t.Errorf("valid names: %+v %v", s.Names, err)
	}
	if _, err := NewSettings("tool", nil, nil, nil, []string{"203.0.113.7"}); err == nil || !strings.Contains(err.Error(), "is an address") {
		t.Errorf("an address as a name: %v", err)
	}
	if _, err := NewSettings("tool", nil, nil, nil, []string{"Upper.example"}); err == nil || !strings.Contains(err.Error(), "tool set") {
		t.Errorf("an invalid name: %v", err)
	}
}
