package netd

import (
	"net/netip"
	"strings"
	"testing"
)

// The level x destination matrix of the egress policy. The host's own addresses, the gateway, loopback, metadata,
// multicast and reserved space are refused at every level; the private ranges only from level lan (or by an
// explicit allow entry); a public address at tool and safe only when it was handed out for an allowed name (not
// in these tests: no name table yet, so an explicit allow entry is the only way).

type dest struct {
	addr    string
	class   string // "public", "private" (level-blocked), "always" (blocked at every level)
	reason  string // a fragment of the refusal at a level that refuses it
	comment string
}

var matrixDests = []dest{
	{"93.184.216.34", "public", "direct address at level tool", "a public address"},
	{"192.168.1.1", "private", "RFC 1918", "a LAN address of another machine"},
	{"100.64.0.1", "private", "carrier-grade NAT", "CGNAT space"},
	{"169.254.1.1", "private", "link-local", "link-local"},
	{"10.0.2.2", "always", "gateway", "the sandbox's gateway (inside RFC 1918)"},
	{"203.0.114.77", "always", "host itself", "the host's own public-looking address"},
	{"192.168.1.50", "always", "host itself", "the host's own private address"},
	{"169.254.169.254", "always", "cloud metadata", "cloud metadata"},
	{"127.0.0.1", "always", "loopback", "loopback"},
	{"224.0.0.1", "always", "multicast", "multicast"},
	{"240.0.0.1", "always", "reserved", "reserved space"},
	{"203.0.113.5", "always", "documentation", "documentation space"},
}

// permittedAt reports whether addr is permitted under s, and the refusal text otherwise.
func permittedAt(t *testing.T, s Settings, addr string) (bool, string) {
	t.Helper()
	p := mustPolicy(s)
	err := p.Check(netip.MustParseAddr(addr))
	if err == nil {
		return true, ""
	}
	return false, err.Error()
}

func TestLevelMatrix(t *testing.T) {
	// expected permission per level, in the order tool, safe, internet, lan
	want := map[string][4]bool{
		"public":  {false, false, true, true},
		"private": {false, false, false, true},
		"always":  {false, false, false, false},
	}
	for _, d := range matrixDests {
		for i, l := range []Level{LevelTool, LevelSafe, LevelInternet, LevelLan} {
			got, why := permittedAt(t, Settings{Level: l}, d.addr)
			if got != want[d.class][i] {
				t.Errorf("%s (%s) at level %s: permitted=%v, want %v (%s)", d.addr, d.comment, l, got, want[d.class][i], why)
			}
			if !got && d.class != "public" && !strings.Contains(why, d.reason) {
				t.Errorf("%s at level %s refused as %q, want the reason %q", d.addr, l, why, d.reason)
			}
		}
	}
}

// lan lifts only the private ranges: the host itself, the gateway, metadata and loopback stay refused, and the
// policy's allow entries cannot reach them either.
func TestLanLiftsOnlyThePrivateRanges(t *testing.T) {
	for _, addr := range []string{"192.168.1.50", "203.0.114.77", "10.0.2.2", "169.254.169.254", "127.0.0.1", "224.0.0.1", "240.0.0.1"} {
		if ok, why := permittedAt(t, Settings{Level: LevelLan}, addr); ok {
			t.Errorf("%s is permitted at lan (%s)", addr, why)
		}
	}
	for _, addr := range []string{"192.168.1.1", "10.9.9.9", "172.20.0.1", "100.64.0.1", "169.254.1.1"} {
		if ok, why := permittedAt(t, Settings{Level: LevelLan}, addr); !ok {
			t.Errorf("%s is refused at lan: %s", addr, why)
		}
	}
	// an allow entry that names metadata or the host cannot reach them, at any level
	for _, l := range []Level{LevelTool, LevelInternet, LevelLan} {
		s := Settings{Level: l, Allow: mustRules(t, "169.254.169.254", "192.168.1.0/24", "203.0.114.77", "127.0.0.0/8")}
		for _, addr := range []string{"169.254.169.254", "192.168.1.50", "203.0.114.77", "127.0.0.1"} {
			if ok, why := permittedAt(t, s, addr); ok {
				t.Errorf("an allow entry reached %s at level %s (%s)", addr, l, why)
			}
		}
	}
}

// Deny wins over every level and over allow entries that match the same address.
func TestDenyWinsAtEveryLevel(t *testing.T) {
	for _, l := range []Level{LevelTool, LevelSafe, LevelInternet, LevelLan} {
		s := Settings{Level: l, Allow: mustRules(t, "93.184.216.34", "192.168.1.0/24"), Deny: mustRules(t, "93.184.216.0/24", "192.168.1.1")}
		if ok, why := permittedAt(t, s, "93.184.216.34"); ok {
			t.Errorf("level %s: an address denied by a CIDR was permitted by an exact allow (%s)", l, why)
		} else if !strings.Contains(why, "denied by egress_deny") {
			t.Errorf("level %s: refused as %q, want the deny reason", l, why)
		}
		if ok, _ := permittedAt(t, s, "192.168.1.1"); ok {
			t.Errorf("level %s: a private address denied by an exact entry was permitted by its allow CIDR", l)
		}
		if ok, _ := permittedAt(t, s, "192.168.1.2"); !ok && l == LevelLan {
			t.Errorf("level lan: 192.168.1.2 is allowed by the CIDR and not denied; refused")
		}
	}
	// deny at internet refuses a public address that nothing else refused
	if ok, _ := permittedAt(t, Settings{Level: LevelInternet, Deny: mustRules(t, "8.8.8.0/24")}, "8.8.8.8"); ok {
		t.Error("a denied public address was permitted at internet")
	}
}

// At tool and safe an explicit IP or CIDR allow entry is the only way to name a destination: exactly that address
// (or range) becomes reachable, and nothing beside it.
func TestAddressAllowAtToolAndSafe(t *testing.T) {
	for _, l := range []Level{LevelTool, LevelSafe} {
		s := Settings{Level: l, Allow: mustRules(t, "93.184.216.34", "198.51.0.0/16")} // second one is documentation space (always blocked)
		if ok, why := permittedAt(t, s, "93.184.216.34"); !ok {
			t.Errorf("level %s: the allowed address is refused: %s", l, why)
		}
		if ok, _ := permittedAt(t, s, "93.184.216.35"); ok {
			t.Errorf("level %s: a neighbour of an allowed address is permitted", l)
		}
		if ok, _ := permittedAt(t, s, "198.51.100.1"); ok {
			t.Errorf("level %s: a range allow reached documentation space", l)
		}
		// a private range named by the user at tool: explicit, so permitted
		s = Settings{Level: l, Allow: mustRules(t, "192.168.1.0/24")}
		if ok, why := permittedAt(t, s, "192.168.1.1"); !ok {
			t.Errorf("level %s: an explicitly allowed private address is refused: %s", l, why)
		}
	}
}

func TestZeroSettingsAreTheDefaultPolicy(t *testing.T) {
	p, err := NewPolicy(nil, netip.MustParseAddr(gatewayS), Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if p.level != LevelTool {
		t.Errorf("the zero policy is level %s, want tool", p.level)
	}
	if err := p.Check(netip.MustParseAddr("93.184.216.34")); err == nil {
		t.Error("the default policy reaches a public address it was not told about")
	}
	if _, err := NewPolicy(nil, netip.MustParseAddr(gatewayS), Settings{Level: "everything"}); err == nil {
		t.Error("an unknown level was accepted")
	}
}

func mustRules(t *testing.T, entries ...string) []Rule {
	t.Helper()
	var out []Rule
	for _, e := range entries {
		r, err := ParseRule(e)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}
