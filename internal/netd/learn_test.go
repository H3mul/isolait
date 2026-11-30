package netd

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// The recorder is bounded: past maxLearned distinct entries the least recently seen is dropped, and the recent ones stay.
func TestRecorderIsBoundedAndDropsTheLeastRecentlySeen(t *testing.T) {
	r := newRecorder()
	now := time.Unix(1000, 0)
	r.now = func() time.Time { now = now.Add(time.Second); return now }
	for i := 0; i < maxLearned+10; i++ {
		r.dns(fmt.Sprintf("n%d.example", i), nil, "allowed", "allowed")
	}
	snap := r.snapshot()
	if len(snap) != maxLearned {
		t.Fatalf("%d entries, want %d", len(snap), maxLearned)
	}
	for _, l := range snap {
		if l.What == "n0.example" || l.What == "n9.example" {
			t.Errorf("the least recently seen %s is still recorded", l.What)
		}
	}
	if snap[0].What != fmt.Sprintf("n%d.example", maxLearned+9) {
		t.Errorf("the most recent entry is not first: %s", snap[0].What)
	}
	// counting: a second sighting adds to the count and keeps the first time
	r.dns(snap[0].What, []netip.Addr{netip.MustParseAddr("203.0.113.7")}, "allowed", "allowed")
	if got := r.snapshot()[0]; got.Count != 2 || got.First.After(got.Last) || got.Addrs[0] != "203.0.113.7" {
		t.Errorf("second sighting: %+v", got)
	}
}

// A nil recorder (learn mode off) records nothing and never panics.
func TestRecorderOffRecordsNothing(t *testing.T) {
	var r *recorder
	r.dns("a.example", nil, "", "")
	r.connect(netip.MustParseAddr("203.0.113.7"), 443, "", "", "")
	r.bytes(netip.MustParseAddr("203.0.113.7"), 443, 1, 1)
	if got := r.snapshot(); got != nil {
		t.Errorf("a nil recorder returned %v", got)
	}
}

// Bytes are added to the connect entry they belong to, and only to one that exists.
func TestRecorderCountsBytesPerConnection(t *testing.T) {
	r := newRecorder()
	a := netip.MustParseAddr("203.0.113.7")
	r.connect(a, 443, "api.example", "allowed", "allowed")
	r.bytes(a, 443, 10, 20)
	r.bytes(a, 80, 99, 99) // no such entry: nothing is created or added
	snap := r.snapshot()
	if len(snap) != 1 || snap[0].BytesOut != 10 || snap[0].BytesIn != 20 || snap[0].Name != "api.example" {
		t.Errorf("connect entry: %+v", snap)
	}
}

// The verdicts a level would give: tool uses the tool set and allow entries; safe also the safe set; a private or
// direct address is refused at both; a deny entry refuses everywhere.
func TestLearnVerdicts(t *testing.T) {
	s, err := NewSettings("internet", []string{"extra.example"}, []string{"blocked.example"}, nil, []string{"api.anthropic.com"})
	if err != nil {
		t.Fatal(err)
	}
	s.SafeNames, err = ParseNames([]string{"pypi.org"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPolicy(nil, netip.MustParseAddr("100.64.0.1"), s)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		level Level
		want  string
	}{
		{"api.anthropic.com", LevelTool, "allowed"},
		{"extra.example", LevelTool, "allowed"},
		{"pypi.org", LevelTool, "refused: not in the tool set"},
		{"pypi.org", LevelSafe, "allowed"},
		{"other.example", LevelSafe, "refused: not in the tool or safe set"},
		{"blocked.example", LevelTool, "refused: denied by egress_deny"},
		{"blocked.example", LevelSafe, "refused: denied by egress_deny"},
	}
	for _, tc := range cases {
		if got := p.verdictName(tc.name, tc.level); got != tc.want {
			t.Errorf("%s at %s: %q, want %q", tc.name, tc.level, got, tc.want)
		}
	}
	// a connect to a public address with no name is a direct address at both levels; with a live name it is allowed
	pub := netip.MustParseAddr("8.8.8.8")
	if got := p.verdictConnect(pub, nil, false, LevelTool); !strings.HasPrefix(got, "refused: ") || !strings.Contains(got, "direct address") {
		t.Errorf("direct public address at tool: %q", got)
	}
	if got := p.verdictConnect(pub, []string{"api.anthropic.com"}, true, LevelTool); got != "allowed" {
		t.Errorf("name-granted address at tool: %q", got)
	}
	if got := p.verdictConnect(netip.MustParseAddr("10.1.2.3"), []string{"api.anthropic.com"}, true, LevelSafe); !strings.HasPrefix(got, "refused: ") {
		t.Errorf("a private address at safe: %q", got)
	}
}
