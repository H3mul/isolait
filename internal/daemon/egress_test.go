package daemon

import (
	"reflect"
	"strings"
	"testing"
	"time"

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

// The level rules: allow sets the level, also a lower one (redeclare-grants 2.2), deny lowers to the level below the one named (and refuses the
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
		{"internet", "allow", "tool", "tool", []string{"egress-set tool"}, ""},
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

// redeclare-grants 2.2: what a command denied in this session, the typed allow takes back; a tool and a request of the agent
// do not, and nothing takes back a denial that the session started with.
func TestDenialIsTakenBackByTheUserOnly(t *testing.T) {
	s, f := egressAt("safe"), &fakeEngine{}
	s.egress.Deny = []string{"settings.example"}
	do := func(verb, arg string, d time.Duration) error {
		t.Helper()
		_, err := s.egressFor(f.send, "s1", verb, arg, d)
		return err
	}
	for _, h := range []string{"cidr:203.0.113.7", "host:a.example", "host:settings.example", "cidr:203.0.113.7"} { // the last is the first one
		if err := do("deny", h, 0); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.egress.Deny) != 3 {
		t.Fatalf("%v", s.egress.Deny)
	}
	edits := s.egress.Edits
	do("lend", "host:a.example", 0)
	do("allow", "host:a.example", 0)
	if len(s.egress.Deny) != 3 || s.egress.Edits != edits {
		t.Errorf("a tool or a request took back a denial: %+v", s.egress)
	}
	if err := do("allow", "host:a.example", time.Minute); err == nil || !strings.Contains(err.Error(), "is denied") {
		t.Errorf("for a time: %v", err)
	}
	for _, h := range []string{"host:a.example", "host:settings.example", "cidr:203.0.113.7", "host:never.example"} {
		if err := do("undeny", h, 0); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(s.egress.Deny, []string{"settings.example"}) || s.egress.Edits != edits+2 {
		t.Errorf("%+v", s.egress)
	}
	if sent := strings.Join(f.sent, "\n"); strings.Count(sent, "egress-undeny") != 2 || strings.Contains(sent, "undeny settings") {
		t.Errorf("%s", sent)
	}
	// and denied again
	if err := do("deny", "host:a.example", 0); err != nil || len(s.egress.Deny) != 2 {
		t.Errorf("%v %v", s.egress.Deny, err)
	}
	if err := do("allow", "tool", time.Minute); err == nil || s.egress.Level != "safe" {
		t.Errorf("--for only opens: %v, %s", err, s.egress.Level)
	}
}
