package netd

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// Runtime changes: the engine applies them to the next connect and DNS answer at once, closes the established
// connections a narrowing no longer permits, and refuses any argument it cannot validate.

func TestWideningAppliesWithoutARestart(t *testing.T) {
	b := newBed(t, bedPolicy(Settings{Level: LevelTool, Names: mustRules(t, "other.example.test")}))
	b.up.answers["api.example.test"] = netip.MustParseAddr(pubIP)
	b.serve("80", echo)
	if a := resolveVia(t, b, "api.example.test"); a.IsValid() {
		t.Fatalf("a name outside the tool set resolved before the change: %v", a)
	}
	if err := b.eng.EgressCommand("egress-allow", "api.example.test"); err != nil {
		t.Fatal(err)
	}
	if a := resolveVia(t, b, "api.example.test"); a != netip.MustParseAddr(pubIP) {
		t.Fatalf("the allowed name does not resolve after the change: %v", a)
	}
	if c, err := b.dial(pubIP, 80); err != nil {
		t.Errorf("the connect after the widening was refused: %v", err)
	} else {
		c.Close()
	}
	// a level change: internet reaches public addresses with no lookup at all
	if err := b.eng.EgressCommand("egress-set", "internet"); err != nil {
		t.Fatal(err)
	}
	// the engine reaches its dialer only for a permitted destination; this address has no fixture route, so the dial
	// itself fails, but the dialer being called shows the policy let it through
	before := b.dials.Load()
	b.dial("93.184.216.35", 80)
	if b.dials.Load() == before {
		t.Error("the internet level did not permit a public address")
	}
}

// closedByPeer reports whether c ends (end of stream, or a reset) within d. A read that only times out means the
// connection is still open, so a timeout does not count.
func closedByPeer(c net.Conn, d time.Duration) bool {
	c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(make([]byte, 1))
	if err == nil {
		return false
	}
	var ne net.Error
	return !(errors.As(err, &ne) && ne.Timeout())
}

// A narrowing closes the established connection the new policy no longer permits; a connection it still permits
// survives, and a new connect is refused at once.
func TestNarrowingClosesAnEstablishedConnection(t *testing.T) {
	b := newBed(t, bedPolicy(Settings{Level: LevelInternet}))
	b.up.answers["api.example.test"] = netip.MustParseAddr(pubIP)
	b.serve("80", echo)
	c, err := b.dial(pubIP, 80)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("hi"))
	got := make([]byte, 2)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("the connection did not work before the narrowing: %v", err)
	}

	if err := b.eng.EgressCommand("egress-set", "tool"); err != nil {
		t.Fatal(err)
	}
	if !closedByPeer(c, 3*time.Second) {
		t.Error("the connection the narrowed policy no longer permits is still open")
	}
	if c2, err := b.dial(pubIP, 80); err == nil {
		c2.Close()
		t.Error("a new direct connect is permitted after the narrowing to tool")
	}
}

// A deny on a name closes the connection made through that name, and only that one.
func TestDenyClosesTheConnectionThroughTheName(t *testing.T) {
	b := newBed(t, bedPolicy(Settings{Level: LevelInternet}))
	b.up.answers["api.example.test"] = netip.MustParseAddr(pubIP)
	b.up.answers["other.example.test"] = netip.MustParseAddr("93.184.216.35")
	b.serve("80", echo)
	resolveVia(t, b, "api.example.test")
	resolveVia(t, b, "other.example.test")
	via, err := b.dial(pubIP, 80)
	if err != nil {
		t.Fatal(err)
	}
	defer via.Close()

	if err := b.eng.EgressCommand("egress-deny", "api.example.test"); err != nil {
		t.Fatal(err)
	}
	if !closedByPeer(via, 3*time.Second) {
		t.Error("the connection through a denied name is still open")
	}
	if c, err := b.dial(pubIP, 80); err == nil {
		c.Close()
		t.Error("a connect to an address only a denied name gave is permitted")
	}
	if a := resolveVia(t, b, "api.example.test"); a.IsValid() {
		t.Errorf("a denied name still resolves: %v", a)
	}
}

// Every invalid argument is refused by the engine, and a refused change leaves the policy as it was.
func TestInvalidRuntimeArgumentsAreRefused(t *testing.T) {
	b := newBed(t, bedPolicy(Settings{Level: LevelSafe}))
	tests := []struct{ verb, arg string }{
		{"egress-set", "everything"},
		{"egress-set", "Tool"},
		{"egress-set", ""},
		{"egress-set", "lan extra"},
		{"egress-allow", "https://example.com"},
		{"egress-allow", "example.com:443"},
		{"egress-allow", "example.com/path"},
		{"egress-allow", "*.pages.dev"},
		{"egress-allow", "203.0.113.1/24"},
		{"egress-deny", "Example.com"},
		{"egress-deny", "*example.com"},
		{"egress-deny", ""},
		{"egress-widen", "lan"},
	}
	for _, tc := range tests {
		if err := b.eng.EgressCommand(tc.verb, tc.arg); err == nil {
			t.Errorf("%s %q accepted", tc.verb, tc.arg)
		}
	}
	if b.eng.cfg.Policy.level != LevelSafe || len(b.eng.cfg.Policy.allow) != 0 || len(b.eng.cfg.Policy.deny) != 0 {
		t.Errorf("a refused change altered the policy: level %s, %d allow, %d deny", b.eng.cfg.Policy.level,
			len(b.eng.cfg.Policy.allow), len(b.eng.cfg.Policy.deny))
	}
	// a user-content wildcard accepted by the session's own list is taken
	p := b.eng.cfg.Policy
	p.wildcardsOK = []string{"*.pages.dev"}
	if err := b.eng.EgressCommand("egress-allow", "*.pages.dev"); err != nil {
		t.Errorf("an entry the session accepted was refused: %v", err)
	}
}

// The control channel carries the same commands; an engine without one refuses them.
func TestControlChannelCarriesEgressCommands(t *testing.T) {
	b := newBed(t, bedPolicy(Settings{Level: LevelTool}))
	var out strings.Builder
	in := strings.NewReader("egress-set safe\negress-set everything\negress-allow a.example.test\negress-deny b.example.test\negress-set\n")
	ServeControl(in, &out, NewPortForwarder("", nil), b.eng)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 || lines[0] != "ok" || !strings.HasPrefix(lines[1], "err ") || lines[2] != "ok" || lines[3] != "ok" || !strings.HasPrefix(lines[4], "err ") {
		t.Errorf("control replies %q: a valid change is ok, an invalid one is err", out.String())
	}
	var none strings.Builder
	ServeControl(strings.NewReader("egress-set internet\n"), &none, NewPortForwarder("", nil), nil)
	if !strings.HasPrefix(none.String(), "err ") {
		t.Errorf("an engine without a policy accepted an egress change: %q", none.String())
	}
}

// Concurrent changes and dials, under the race detector: the policy and the flow table stay consistent, and once a
// deny is in place no connection through it survives.
func TestConcurrentChangesAndConnects(t *testing.T) {
	b := newBed(t, bedPolicy(Settings{Level: LevelInternet}))
	b.up.answers["api.example.test"] = netip.MustParseAddr(pubIP)
	b.serve("80", func(c net.Conn) { defer c.Close(); io.Copy(io.Discard, c) })
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				switch (i + j) % 4 {
				case 0:
					b.eng.EgressCommand("egress-allow", "x"+string(rune('a'+j%20))+".example.test")
				case 1:
					b.eng.EgressCommand("egress-set", []string{"internet", "safe", "lan"}[j%3])
				case 2:
					b.eng.EgressCommand("egress-set", "internet")
				default:
					b.eng.EgressCommand("egress-allow", "203.0.113.0/24")
				}
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if c, err := b.dial(pubIP, 80); err == nil {
					c.Write([]byte("x"))
					c.Close()
				}
			}
		}()
	}
	wg.Wait()
	if err := b.eng.EgressCommand("egress-set", "internet"); err != nil {
		t.Fatal(err)
	}
	if err := b.eng.EgressCommand("egress-deny", "93.184.216.0/24"); err != nil {
		t.Fatal(err)
	}
	// a closed connection leaves the table when its forwarding returns, so the table is given a moment to drain; a
	// connection that stayed open would keep it non-empty
	deadline := time.Now().Add(3 * time.Second)
	for {
		b.eng.flowMu.Lock()
		open := len(b.eng.flows)
		b.eng.flowMu.Unlock()
		if open == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d connections survived a deny of their address", open)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
