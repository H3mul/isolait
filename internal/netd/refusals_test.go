package netd

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func fakeClock(t *refusalTable) *time.Time {
	at := time.Unix(4_000_000, 0)
	t.now = func() time.Time { return at }
	return &at
}

func TestRefusalTableCountsAndKeepsFirstAndLast(t *testing.T) {
	tb := newRefusalTable()
	clock := fakeClock(tb)
	tb.record("dns", "registry.example", "not in the tool set", "isolait allow egress host:registry.example")
	*clock = clock.Add(time.Minute)
	tb.record("dns", "registry.example", "not in the tool set", "isolait allow egress host:registry.example")
	tb.record("dns", "registry.example", "denied by egress_deny", "")
	rs := tb.Recent(5)
	if len(rs) != 1 {
		t.Fatalf("%d entries for one name", len(rs))
	}
	r := rs[0]
	if r.Count != 3 || r.Reason != "denied by egress_deny" || r.Suggest != "" {
		t.Errorf("the latest reason and command replace the earlier ones: %+v", r)
	}
	if !r.Last.After(r.First) {
		t.Errorf("first %v, last %v: the last refusal is later", r.First, r.Last)
	}
}

func TestRefusalTableIsBoundedAndDropsTheLeastRecentlySeen(t *testing.T) {
	tb := newRefusalTable()
	clock := fakeClock(tb)
	for i := 0; i < maxRefusals+40; i++ {
		*clock = clock.Add(time.Second)
		tb.record("dns", fmt.Sprintf("n%03d.example", i), "not in the tool set", "")
	}
	if len(tb.m) != maxRefusals {
		t.Fatalf("the table holds %d entries, want %d", len(tb.m), maxRefusals)
	}
	// a name refused again is seen again: it survives the next evictions
	*clock = clock.Add(time.Second)
	tb.record("dns", "n000.example", "not in the tool set", "")
	for i := 0; i < 10; i++ {
		*clock = clock.Add(time.Second)
		tb.record("dns", fmt.Sprintf("late%02d.example", i), "not in the tool set", "")
	}
	if _, ok := tb.m["dns n000.example"]; !ok {
		t.Error("a recently seen entry was dropped before older ones")
	}
	if _, ok := tb.m["dns n001.example"]; ok {
		t.Error("the least recently seen entry survived")
	}
}

func TestRefusalTableOrdersNewestFirstAndLimits(t *testing.T) {
	tb := newRefusalTable()
	clock := fakeClock(tb)
	for _, n := range []string{"a.example", "b.example", "c.example", "d.example", "e.example", "f.example", "g.example"} {
		*clock = clock.Add(time.Second)
		tb.record("dns", n, "not in the tool set", "")
	}
	got := tb.Recent(refusalsShown)
	if len(got) != refusalsShown {
		t.Fatalf("%d entries, want the %d most recent", len(got), refusalsShown)
	}
	if got[0].What != "g.example" || got[len(got)-1].What != "c.example" {
		t.Errorf("order %v: the most recent first", got)
	}
}

// The fix command: a refused name is allowed by name; a refused private or direct address by its address; a deny and
// an always-blocked address have none.
func TestConnectFixOnlyWhereAnAllowWouldHelp(t *testing.T) {
	tests := []struct {
		addr, why, want string
	}{
		{"93.184.216.34", "direct address at level tool", "isolait allow egress cidr:93.184.216.34"},
		{"192.168.1.1", "private network (RFC 1918)", "isolait allow egress cidr:192.168.1.1"},
		{"100.64.0.1", "carrier-grade NAT", "isolait allow egress cidr:100.64.0.1"},
		{"93.184.216.34", "denied by egress_deny", ""},
		{"169.254.169.254", "cloud metadata service", ""},
		{"127.0.0.1", "loopback", ""},
		{"10.0.2.2", "the sandbox gateway", ""},
	}
	for _, tc := range tests {
		if got := connectFix(netip.MustParseAddr(tc.addr), tc.why); got != tc.want {
			t.Errorf("%s (%s): fix %q, want %q", tc.addr, tc.why, got, tc.want)
		}
	}
}

// A refused name fails fast with NXDOMAIN and is recorded with its command; a refused connect fails at once as a
// refused connection, and is recorded too.
func TestRefusalsFailFastAndAreRecorded(t *testing.T) {
	b := newBed(t, bedPolicy(Settings{Level: LevelTool, Names: mustRules(t, "api.example.test")}))
	u := gatewayUDP(t, b)
	defer u.Close()
	start := time.Now()
	u.Write(buildQuery(11, "registry.example.test"))
	if resp := readReply(t, u); resp[3]&0xf != 3 {
		t.Errorf("a refused name got rcode %d", resp[3]&0xf)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("a refused name took %v to fail", took)
	}

	start = time.Now()
	c, err := b.dial(pubIP, 443)
	took := time.Since(start)
	if err == nil {
		c.Close()
		t.Fatal("a direct connect was permitted at tool")
	}
	if !strings.Contains(err.Error(), "refused") || took > time.Second {
		t.Errorf("a refused connect: error %q after %v, want a refused connection at once", err, took)
	}

	var got []Refusal
	line, err := b.eng.controlLine("refusals")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		t.Fatalf("refusals %q: %v", line, err)
	}
	if len(got) != 2 {
		t.Fatalf("recorded %d refusals, want 2: %+v", len(got), got)
	}
	fixes := map[string]string{}
	for _, r := range got {
		fixes[r.Kind+" "+r.What] = r.Suggest
	}
	if fixes["dns registry.example.test"] != "isolait allow egress host:registry.example.test" {
		t.Errorf("the name's command: %q", fixes["dns registry.example.test"])
	}
	if fixes["connect "+pubIP] != "isolait allow egress cidr:"+pubIP {
		t.Errorf("the address's command: %q", fixes["connect "+pubIP])
	}
}
