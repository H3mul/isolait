package daemon

import (
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/config"
)

// fakeEngine records the commands the daemon sends to the engine and answers ok (or fails when fail is set).
type fakeEngine struct {
	sent []string
	fail bool
}

func (f *fakeEngine) send(line string) (string, error) {
	f.sent = append(f.sent, line)
	if f.fail {
		return "", errString("engine refused")
	}
	return "", nil
}

type errString string

func (e errString) Error() string { return string(e) }

func egressAt(level string) *sessionState {
	return &sessionState{egress: newEgressStatus(configEgress(level))}
}

// The level rules: allow raises (and refuses to narrow), deny lowers to the level below the one named (and refuses the
// lowest), and a change that is already in effect sends nothing.
func TestEgressLevelRules(t *testing.T) {
	tests := []struct {
		from, verb, arg string
		wantLevel       string   // the level afterwards
		wantSent        []string // commands to the engine
		wantErr         string   // a fragment of the refusal
	}{
		{"tool", "allow", "safe", "safe", []string{"egress-set safe"}, ""},
		{"tool", "allow", "lan", "lan", []string{"egress-set lan"}, ""},
		{"tool", "allow", "tool", "tool", nil, ""},
		{"internet", "allow", "tool", "internet", nil, "raises the level"},
		{"internet", "deny", "lan", "internet", nil, ""}, // already narrower than lan
		{"lan", "deny", "lan", "internet", []string{"egress-set internet"}, ""},
		{"lan", "deny", "internet", "safe", []string{"egress-set safe"}, ""},
		{"safe", "deny", "safe", "tool", []string{"egress-set tool"}, ""},
		{"tool", "deny", "tool", "tool", nil, "lowest level"},
		{"tool", "allow", "host:api.example.com", "tool", []string{"egress-allow api.example.com"}, ""},
		{"tool", "allow", "cidr:203.0.113.0/24", "tool", []string{"egress-allow 203.0.113.0/24"}, ""},
		{"lan", "deny", "host:bad.example", "lan", []string{"egress-deny bad.example"}, ""},
		{"tool", "allow", "npm", "tool", nil, "not an egress level"}, // a provider name needs egress-providers
		{"tool", "allow", "tool-x", "tool", nil, "not an egress level"},
	}
	for _, tc := range tests {
		s := egressAt(tc.from)
		f := &fakeEngine{}
		_, err := s.changeEgress(f.send, "s1", tc.verb, tc.arg)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s %s egress %s: %v, want %q", tc.from, tc.verb, tc.arg, err, tc.wantErr)
			}
		} else if err != nil {
			t.Errorf("%s %s egress %s: %v", tc.from, tc.verb, tc.arg, err)
		}
		if s.egress.Level != tc.wantLevel {
			t.Errorf("%s %s egress %s: level %s, want %s", tc.from, tc.verb, tc.arg, s.egress.Level, tc.wantLevel)
		}
		if strings.Join(f.sent, "|") != strings.Join(tc.wantSent, "|") {
			t.Errorf("%s %s egress %s: sent %v, want %v", tc.from, tc.verb, tc.arg, f.sent, tc.wantSent)
		}
	}
}

// Entries accumulate without duplicates and are shown; a failing engine leaves the status unchanged.
func TestEgressEntriesAndFailures(t *testing.T) {
	s := egressAt("tool")
	f := &fakeEngine{}
	for _, a := range []string{"host:a.example", "host:a.example", "cidr:10.1.0.0/16"} {
		if _, err := s.changeEgress(f.send, "s1", "allow", a); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Join(s.egress.Allow, ",") != "a.example,10.1.0.0/16" {
		t.Errorf("allow entries %v: a repeated entry is kept once", s.egress.Allow)
	}
	if len(s.egress.Changes) != 3 {
		t.Errorf("changes %v: each change is recorded", s.egress.Changes)
	}
	before := s.egress
	f.fail = true
	if _, err := s.changeEgress(f.send, "s1", "deny", "host:b.example"); err == nil {
		t.Error("an engine refusal was not reported")
	}
	if strings.Join(s.egress.Deny, ",") != "" || len(s.egress.Changes) != len(before.Changes) {
		t.Errorf("a refused change was recorded: %+v", s.egress)
	}
	if _, err := s.changeEgress(f.send, "s1", "sideways", "x"); err == nil {
		t.Error("an unknown verb was accepted")
	}
}

func configEgress(level string) config.EgressConfig { return config.EgressConfig{Level: level} }
