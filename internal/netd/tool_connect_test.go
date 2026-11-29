package netd

import (
	"io"
	"net/netip"
	"testing"
	"time"
)

// resolveVia asks the engine's gateway for name and returns the address it answered (invalid if none).
func resolveVia(t *testing.T, b *bed, name string) netip.Addr {
	t.Helper()
	u := gatewayUDP(t, b)
	defer u.Close()
	u.Write(buildQuery(uint16(len(name)), name))
	a, _ := answerA(readReply(t, u))
	return a
}

// At tool, a connect reaches the address a name in the tool set was answered with, and nothing else: no direct
// address, and no private address even when an allowed name resolves to one.
func TestToolConnectsOnlyToAddressesGrantedForAllowedNames(t *testing.T) {
	b := newBed(t, bedPolicy(Settings{Level: LevelTool, Names: mustRules(t, "api.example.test", "internal.example.test")}))
	b.up.answers["api.example.test"] = netip.MustParseAddr(pubIP)
	b.up.answers["other.example.test"] = netip.MustParseAddr("93.184.216.35")
	b.up.answers["internal.example.test"] = netip.MustParseAddr("10.1.2.3")
	b.serve("80", echo)

	if c, err := b.dial(pubIP, 80); err == nil {
		c.Close()
		t.Fatal("a direct connect to a public address with no lookup succeeded at tool")
	}
	if a := resolveVia(t, b, "api.example.test"); a != netip.MustParseAddr(pubIP) {
		t.Fatalf("the allowed name was not answered: %v", a)
	}
	c, err := b.dial(pubIP, 80)
	if err != nil {
		t.Fatalf("the granted address was refused: %v", err)
	}
	c.Write([]byte("hi"))
	got := make([]byte, 2)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "hi" {
		t.Errorf("the granted connection does not carry data: %q %v", got, err)
	}
	c.Close()

	// a name outside the tool set is refused by the gateway: its address is never granted
	if a := resolveVia(t, b, "other.example.test"); a.IsValid() {
		t.Errorf("a name outside the tool set was answered %v", a)
	}
	dials := b.dials.Load()
	if c, err := b.dial("93.184.216.35", 80); err == nil {
		c.Close()
		t.Error("a connect to an address only a refused name would have given was permitted")
	}
	if b.dials.Load() != dials {
		t.Error("the engine dialed an address it had not granted")
	}

	// an allowed name whose answer is private: the connect is refused without dialing
	if a := resolveVia(t, b, "internal.example.test"); a != netip.MustParseAddr("10.1.2.3") {
		t.Fatalf("the private answer was not returned: %v", a)
	}
	dials = b.dials.Load()
	if c, err := b.dial("10.1.2.3", 80); err == nil {
		c.Close()
		t.Error("a private address an allowed name resolved to was reached at tool")
	}
	if b.dials.Load() != dials {
		t.Error("the engine dialed a private address at tool")
	}
}

// An explicit IP or CIDR allow entry is the one way to reach an address without a lookup, and only that address.
func TestToolDirectAddressAllowEntry(t *testing.T) {
	b := newBed(t, bedPolicy(Settings{Level: LevelTool, Allow: mustRules(t, pubIP)}))
	b.serve("80", echo)
	c, err := b.dial(pubIP, 80)
	if err != nil {
		t.Fatalf("the explicitly allowed address was refused: %v", err)
	}
	c.Close()
	if c, err := b.dial("93.184.216.35", 80); err == nil {
		c.Close()
		t.Error("a neighbour of the allowed address was reached")
	}
}

// A grant lapses for new connects only: a connection made under it keeps working after the lapse, and a new one is
// refused until the name is resolved again.
func TestLongLivedConnectionSurvivesGrantLapse(t *testing.T) {
	b := newBed(t, bedPolicy(Settings{Level: LevelTool, Names: mustRules(t, "api.example.test")}))
	b.up.answers["api.example.test"] = netip.MustParseAddr(pubIP)
	b.serve("80", echo)
	clock := time.Unix(3_000_000, 0)
	b.eng.cfg.Policy.grants.now = func() time.Time { return clock }

	resolveVia(t, b, "api.example.test")
	c, err := b.dial(pubIP, 80)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	clock = clock.Add(20 * time.Minute) // well past the 330 s floor
	c.Write([]byte("still"))
	got := make([]byte, 5)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "still" {
		t.Fatalf("the established connection was cut when its grant lapsed: %q %v", got, err)
	}

	if c2, err := b.dial(pubIP, 80); err == nil {
		c2.Close()
		t.Error("a new connect to a lapsed grant was permitted")
	}
	resolveVia(t, b, "api.example.test")
	c3, err := b.dial(pubIP, 80)
	if err != nil {
		t.Errorf("a re-resolved name was refused: %v", err)
	} else {
		c3.Close()
	}
}
