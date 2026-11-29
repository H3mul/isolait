package netd

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// encodeName is a name in wire form, without compression.
func encodeName(name string) []byte {
	var b []byte
	if name != "" {
		for _, l := range strings.Split(name, ".") {
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
	}
	return append(b, 0)
}

type rec struct {
	owner string
	typ   uint16
	ttl   uint32
	data  []byte
}

// reply builds a response to the question qname with the given records in the answer section.
func reply(id uint16, qname string, rcode byte, recs ...rec) []byte {
	m := make([]byte, 12)
	binary.BigEndian.PutUint16(m, id)
	binary.BigEndian.PutUint16(m[2:], 0x8180|uint16(rcode))
	binary.BigEndian.PutUint16(m[4:], 1)
	binary.BigEndian.PutUint16(m[6:], uint16(len(recs)))
	m = append(m, encodeName(qname)...)
	m = append(m, 0, 1, 0, 1)
	for _, r := range recs {
		m = append(m, encodeName(r.owner)...)
		m = append(m, byte(r.typ>>8), byte(r.typ), 0, 1)
		m = binary.BigEndian.AppendUint32(m, r.ttl)
		m = append(m, byte(len(r.data)>>8), byte(len(r.data)))
		m = append(m, r.data...)
	}
	return m
}

func a(ip string) rec { return rec{typ: typeA, data: netip.MustParseAddr(ip).AsSlice()} }

func cname(owner, target string) rec {
	return rec{owner: owner, typ: typeCNAME, ttl: 60, data: encodeName(target)}
}

func withOwner(r rec, owner string, ttl uint32) rec { r.owner, r.ttl = owner, ttl; return r }

func TestParseAnswerDirectA(t *testing.T) {
	r := reply(7, "api.example.test", 0, withOwner(a("93.184.216.34"), "api.example.test", 120))
	ans, err := parseAnswer(r, 7, "api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(ans.addrs) != 1 || ans.addrs[0] != netip.MustParseAddr("93.184.216.34") || ans.ttl != 120 {
		t.Errorf("addrs %v ttl %d", ans.addrs, ans.ttl)
	}
	if len(ans.names) != 1 || ans.names[0] != "api.example.test" {
		t.Errorf("names %v", ans.names)
	}
}

func TestParseAnswerFollowsCNAMEChainInAnyOrder(t *testing.T) {
	// the A records come before the CNAME that leads to their owner, and a second hop follows
	r := reply(9, "www.example.test", 0,
		withOwner(a("198.51.100.9"), "edge.cdn.test", 30), // documentation space here only to show the owner match
		rec{owner: "www.example.test", typ: typeCNAME, ttl: 60, data: encodeName("front.cdn.test")},
		rec{owner: "front.cdn.test", typ: typeCNAME, ttl: 60, data: encodeName("edge.cdn.test")},
		withOwner(a("93.184.216.34"), "edge.cdn.test", 120),
	)
	ans, err := parseAnswer(r, 9, "www.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(ans.addrs) != 2 {
		t.Errorf("addrs %v: both A records on the chain must be granted", ans.addrs)
	}
	if ans.ttl != 30 {
		t.Errorf("ttl %d: the smallest record TTL on the chain is 30", ans.ttl)
	}
	want := []string{"www.example.test", "front.cdn.test", "edge.cdn.test"}
	if strings.Join(ans.names, ",") != strings.Join(want, ",") {
		t.Errorf("names %v, want %v", ans.names, want)
	}
}

func TestParseAnswerIgnoresRecordsOffTheChain(t *testing.T) {
	// an injected record for another owner must grant nothing
	r := reply(3, "api.example.test", 0,
		withOwner(a("93.184.216.34"), "api.example.test", 60),
		withOwner(a("6.6.6.6"), "evil.test", 60),
	)
	ans, err := parseAnswer(r, 3, "api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(ans.addrs) != 1 || ans.addrs[0] != netip.MustParseAddr("93.184.216.34") {
		t.Errorf("addrs %v: a record for an owner off the chain was granted", ans.addrs)
	}
}

func TestParseAnswerNXDOMAINGrantsNothing(t *testing.T) {
	ans, err := parseAnswer(reply(1, "nope.example.test", 3), 1, "nope.example.test")
	if err != nil || len(ans.addrs) != 0 {
		t.Errorf("%v %v", ans, err)
	}
}

func TestParseAnswerRejectsMalformedReplies(t *testing.T) {
	ok := reply(5, "api.example.test", 0, withOwner(a("93.184.216.34"), "api.example.test", 60))
	cut := func(n int) []byte { return ok[:n] }
	withID := append([]byte(nil), ok...)
	binary.BigEndian.PutUint16(withID, 6)
	notResp := append([]byte(nil), ok...)
	notResp[2] &^= 0x80
	other := reply(5, "other.example.test", 0, withOwner(a("93.184.216.34"), "other.example.test", 60))
	// a record whose owner is a pointer to itself (a compression loop), and one pointing forward
	question := append(append([]byte(nil), ok[:12]...), encodeName("api.example.test")...)
	question = append(question, 0, 1, 0, 1)
	self := byte(len(question))
	loop := append(append([]byte(nil), question...), 0xc0, self, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
	binary.BigEndian.PutUint16(loop[6:], 1)
	// the first record's owner points forward to a valid name for the question, which is the second record's owner:
	// only the direction rule rejects it
	rr1 := []byte{0xc0, byte(len(question) + 16), 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4}
	rr2 := append(append(append([]byte(nil), encodeName("api.example.test")...), 0, 1, 0, 1, 0, 0, 0, 60, 0, 4), 5, 6, 7, 8)
	fwd := append(append(append([]byte(nil), question...), rr1...), rr2...)
	binary.BigEndian.PutUint16(fwd[6:], 2)
	tooMany := append([]byte(nil), ok[:12]...)
	binary.BigEndian.PutUint16(tooMany[4:], 300)
	binary.BigEndian.PutUint16(tooMany[6:], 300)
	big := make([]byte, maxDNSMessage+1)
	binary.BigEndian.PutUint16(big, 5)
	binary.BigEndian.PutUint16(big[2:], 0x8000)
	chain := []rec{}
	prev := "api.example.test"
	for i := 0; i < maxChain+2; i++ {
		next := strings.Repeat("c", 3) + string(rune('a'+i)) + ".cdn.test"
		chain = append(chain, rec{owner: prev, typ: typeCNAME, ttl: 60, data: encodeName(next)})
		prev = next
	}
	longChain := reply(5, "api.example.test", 0, chain...)
	tests := map[string][]byte{
		"truncated in a record":   cut(len(ok) - 2),
		"truncated in the header": cut(7),
		"wrong id":                withID,
		"not a response":          notResp,
		"another question name":   other,
		"compression loop":        loop,
		"forward pointer":         fwd,
		"too many records":        tooMany,
		"oversized":               big,
		"CNAME chain too long":    longChain,
	}
	for what, m := range tests {
		if _, err := parseAnswer(m, 5, "api.example.test"); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	if _, err := parseAnswer(ok, 5, "api.example.test"); err != nil {
		t.Errorf("the well-formed reply was refused: %v", err)
	}
}

func TestGrantLifetimeFloorAndExpiry(t *testing.T) {
	g := newGrantTable()
	clock := time.Unix(1_000_000, 0)
	g.now = func() time.Time { return clock }
	addr := netip.MustParseAddr("93.184.216.34")

	// a TTL below the floor gets the floor: 300 s + 30 s
	g.add([]netip.Addr{addr}, []string{"api.example.test"}, 10)
	clock = clock.Add(329 * time.Second)
	if _, live := g.lookup(addr); !live {
		t.Error("a grant with a 10 s TTL lapsed before the 330 s floor")
	}
	clock = clock.Add(2 * time.Second)
	names, live := g.lookup(addr)
	if live {
		t.Error("the grant is still live after its floor and slack")
	}
	if len(names) != 1 || names[0] != "api.example.test" {
		t.Errorf("a lapsed grant keeps its names for deny checks: %v", names)
	}

	// a long TTL is honoured: 3600 s + 30 s
	g.add([]netip.Addr{addr}, []string{"api.example.test"}, 3600)
	clock = clock.Add(3629 * time.Second)
	if _, live := g.lookup(addr); !live {
		t.Error("a 3600 s TTL lapsed early")
	}
	clock = clock.Add(2 * time.Second)
	if _, live := g.lookup(addr); live {
		t.Error("a 3600 s TTL outlived its slack")
	}
}

func TestGrantsAccumulateNamesAndAreBounded(t *testing.T) {
	g := newGrantTable()
	addr := netip.MustParseAddr("93.184.216.34")
	for i := 0; i < maxNames+5; i++ {
		g.add([]netip.Addr{addr}, []string{strings.Repeat("n", i+1) + ".example.test"}, 60)
	}
	if names, _ := g.lookup(addr); len(names) != maxNames {
		t.Errorf("an address kept %d names, want at most %d", len(names), maxNames)
	}
	// more addresses than the table holds: the table stays within its bound
	var many []netip.Addr
	for i := 0; i < maxGrants+500; i++ {
		many = append(many, netip.AddrFrom4([4]byte{93, byte(i >> 8), byte(i), 1}))
	}
	g.add(many, []string{"big.example.test"}, 60)
	if len(g.m) > maxGrants {
		t.Errorf("the table holds %d addresses, want at most %d", len(g.m), maxGrants)
	}
}

// The policy's view: a granted address is reachable at tool only while its grant is live and its name is allowed.
func TestGrantedAddressIsReachableOnlyWhileLiveAndAllowed(t *testing.T) {
	clock := time.Unix(2_000_000, 0)
	p := mustPolicy(Settings{Level: LevelTool, Names: mustRules(t, "api.example.test")})
	p.grants.now = func() time.Time { return clock }
	addr := netip.MustParseAddr("93.184.216.34")
	if err := p.Check(addr); err == nil {
		t.Fatal("an address nobody resolved is reachable at tool")
	}
	p.grants.add([]netip.Addr{addr}, []string{"api.example.test"}, 60)
	if err := p.Check(addr); err != nil {
		t.Errorf("a granted address for an allowed name is refused: %v", err)
	}
	clock = clock.Add(400 * time.Second)
	if err := p.Check(addr); err == nil {
		t.Error("an address whose grant has lapsed is still reachable for a new connect")
	}

	// a grant for a name that is no longer allowed does not count (the same as after a narrowing)
	p2 := mustPolicy(Settings{Level: LevelTool, Names: mustRules(t, "other.example.test")})
	p2.grants.add([]netip.Addr{addr}, []string{"api.example.test"}, 60)
	if err := p2.Check(addr); err == nil {
		t.Error("a grant for a name outside the tool set is reachable")
	}

	// the same address is still refused when a private address was the answer
	priv := netip.MustParseAddr("10.1.2.3")
	p.grants.add([]netip.Addr{priv}, []string{"api.example.test"}, 60)
	if err := p.Check(priv); err == nil || !strings.Contains(err.Error(), "RFC 1918") {
		t.Errorf("a private answer was not refused as private: %v", err)
	}
}

// A deny entry for a name in the CNAME chain refuses the address even though the question name is allowed.
func TestDenyMatchesCNAMETargetsOfAGrant(t *testing.T) {
	p := mustPolicy(Settings{Level: LevelTool, Names: mustRules(t, "api.example.test"), Deny: mustRules(t, "*.cdn.test")})
	addr := netip.MustParseAddr("93.184.216.34")
	p.grants.add([]netip.Addr{addr}, []string{"api.example.test", "edge.cdn.test"}, 60)
	if err := p.Check(addr); err == nil || !strings.Contains(err.Error(), "denied by egress_deny") {
		t.Errorf("a denied CNAME target did not refuse the address: %v", err)
	}
}
