// Package netd is the network engine: a user-space TCP/IP stack behind the sandbox's only network device that
// forwards the sandbox's TCP connections to the internet, answers its DNS, and refuses everything else. It
// runs as its own process, outside the sandbox, so a bug in packet parsing cannot reach the daemon's mount
// authority and sandboxed code cannot signal, reconfigure or bypass it.
package netd

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
)

// rangeClass says how a range is blocked. Always-blocked ranges are refused at every level and no allow entry
// reaches them. Private ranges are refused below level lan; an explicit allow entry (an address or CIDR the user
// named) may still reach them, and level lan reaches them all.
type rangeClass int

const (
	classNone rangeClass = iota
	classAlways
	classPrivate
)

// A blocked range and why. The list is the specification's: loopback, private, carrier-grade NAT, link-local,
// multicast and cloud-metadata space, plus everything that is not a routable unicast address.
var blockedRanges = []struct {
	prefix netip.Prefix
	why    string
	class  rangeClass
}{
	// cloud metadata endpoints first, so they are reported as what they are
	{netip.MustParsePrefix("169.254.169.254/32"), "cloud metadata service", classAlways},
	{netip.MustParsePrefix("169.254.170.2/32"), "cloud metadata service", classAlways},
	{netip.MustParsePrefix("100.100.100.200/32"), "cloud metadata service", classAlways},
	{netip.MustParsePrefix("192.0.0.192/32"), "cloud metadata service", classAlways},
	{netip.MustParsePrefix("168.63.129.16/32"), "cloud metadata service", classAlways},

	{netip.MustParsePrefix("0.0.0.0/8"), "unspecified or 'this network' address", classAlways},
	{netip.MustParsePrefix("10.0.0.0/8"), "private network (RFC 1918)", classPrivate},
	{netip.MustParsePrefix("100.64.0.0/10"), "carrier-grade NAT", classPrivate},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback", classAlways},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local", classPrivate},
	{netip.MustParsePrefix("172.16.0.0/12"), "private network (RFC 1918)", classPrivate},
	{netip.MustParsePrefix("192.0.0.0/24"), "IETF protocol assignments", classAlways},
	{netip.MustParsePrefix("192.0.2.0/24"), "documentation range (TEST-NET-1)", classAlways},
	{netip.MustParsePrefix("192.88.99.0/24"), "6to4 relay anycast", classAlways},
	{netip.MustParsePrefix("192.168.0.0/16"), "private network (RFC 1918)", classPrivate},
	{netip.MustParsePrefix("198.18.0.0/15"), "benchmarking range", classAlways},
	{netip.MustParsePrefix("198.51.100.0/24"), "documentation range (TEST-NET-2)", classAlways},
	{netip.MustParsePrefix("203.0.113.0/24"), "documentation range (TEST-NET-3)", classAlways},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast", classAlways},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved or broadcast", classAlways},
}

// Settings is an egress policy as written: the level, the allow and deny entries, and the names of the tool set (the
// hosts of the selected providers and of introspected base URLs, computed by the CLI). Allow entries that name hosts
// are allowed names too. The zero value is the default policy: level tool, nothing allowed.
type Settings struct {
	Level       Level
	Allow       []Rule
	Deny        []Rule
	Names       []Rule   // the tool set's host names (at levels tool and safe, the only names the DNS filter answers)
	WildcardsOK []string // egress_allow_wildcards_ok: user-content entries accepted by the user
}

// NewSettings validates a policy's textual form (from the configuration or the command line) and returns it. The
// level "" is the default. Every entry is checked here, in the engine, not only by the CLI that wrote it.
func NewSettings(level string, allow, deny, wildcardsOK, names []string) (Settings, error) {
	s := Settings{Level: DefaultLevel, WildcardsOK: wildcardsOK}
	if level != "" {
		l, err := ParseLevel(level)
		if err != nil {
			return Settings{}, err
		}
		s.Level = l
	}
	for _, e := range allow {
		r, err := ParseRule(e)
		if err != nil {
			return Settings{}, err
		}
		if err := CheckAllowEntry(r, wildcardsOK); err != nil {
			return Settings{}, err
		}
		s.Allow = append(s.Allow, r)
	}
	for _, e := range deny {
		r, err := ParseRule(e)
		if err != nil {
			return Settings{}, err
		}
		s.Deny = append(s.Deny, r)
	}
	for _, e := range names {
		r, err := ParseRule(e)
		switch {
		case err != nil:
			return Settings{}, fmt.Errorf("the tool set: %w", err)
		case !r.IsName():
			return Settings{}, fmt.Errorf("the tool set holds host names; %q is an address", e)
		}
		s.Names = append(s.Names, r)
	}
	return s, nil
}

// Policy decides which destinations the sandbox may reach. It is applied twice to every connection: on the
// destination the guest asked for, and again on the address actually dialed, after name resolution, so a name
// that resolves to a private address (DNS rebinding) is refused and there is no check-then-use gap.
//
// The evaluation for a connect to address A (from the name N the DNS filter granted it, if any):
//  1. always-blocked infrastructure (gateway, the host's own addresses, loopback, metadata, multicast, reserved,
//     IPv6): refused at every level;
//  2. a deny entry matching A or N: refused; deny wins over everything after this point;
//  3. an allow entry matching A or N: permitted;
//  4. the level: tool and safe permit an address handed out for an allowed name, outside the private ranges;
//     internet permits any public address; lan permits the private ranges too.
type Policy struct {
	host    map[netip.Addr]bool // the host's own addresses
	gateway netip.Addr          // the address the sandbox sees as its gateway (where DNS is answered)

	mu          sync.RWMutex // guards the level and the lists: runtime changes take it for writing
	level       Level
	allow       []Rule
	deny        []Rule
	names       []Rule
	wildcardsOK []string
	grants      *grantTable // the addresses handed out for names, by the DNS answers

	// permit overrides a block; it exists so tests can let the engine reach local fixture servers. It is
	// unexported and never set by product code.
	permit func(netip.Addr) bool
}

// NewPolicy returns the policy for a sandbox whose gateway is gateway, on a host with the given own addresses.
func NewPolicy(hostAddrs []netip.Addr, gateway netip.Addr, s Settings) (*Policy, error) {
	if s.Level == "" {
		s.Level = DefaultLevel
	}
	if s.Level.rank() < 0 {
		return nil, fmt.Errorf("netd: %q is not an egress level", s.Level)
	}
	p := &Policy{host: map[netip.Addr]bool{}, gateway: gateway.Unmap(), level: s.Level, allow: s.Allow, deny: s.Deny, names: s.Names,
		wildcardsOK: s.WildcardsOK, grants: newGrantTable()}
	for _, a := range hostAddrs {
		p.host[a.Unmap()] = true
	}
	return p, nil
}

// HostAddresses lists this machine's own IPv4 addresses.
func HostAddresses() []netip.Addr {
	var out []netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.Unmap().Is4() {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

// BlockedError says why a destination was refused.
type BlockedError struct {
	Addr netip.Addr
	Why  string
}

func (e *BlockedError) Error() string {
	return fmt.Sprintf("destination %s refused: %s", e.Addr, e.Why)
}

// Check returns nil when the sandbox may connect to addr, or a *BlockedError. It judges a new connect: a grant that
// has lapsed no longer counts.
func (p *Policy) Check(addr netip.Addr) error {
	names, live := p.grants.lookup(addr.Unmap())
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.decide(addr, names, live)
}

// stillPermits judges an established connection to addr, reached through names: the same evaluation as a new connect,
// except that a grant lapsing does not close it (only a narrowed policy does).
func (p *Policy) stillPermits(addr netip.Addr, names []string) error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.decide(addr, names, true)
}

// decide applies the whole policy to a destination. The caller holds mu.
func (p *Policy) decide(addr netip.Addr, names []string, live bool) error {
	a := addr.Unmap() // an IPv4-mapped IPv6 address is judged as the IPv4 address it carries
	if p.permit != nil && p.permit(a) {
		return nil
	}
	if !a.Is4() {
		return &BlockedError{addr, "IPv6 is not supported"}
	}
	if a == p.gateway {
		return &BlockedError{a, "the sandbox gateway"}
	}
	if p.host[a] {
		return &BlockedError{a, "an address of the host itself"}
	}
	class, why := classify(a)
	if class == classAlways {
		return &BlockedError{a, why}
	}
	return p.evaluate(a, names, live, class, why)
}

// setLevel changes the level and reports whether the change narrows the policy.
func (p *Policy) setLevel(l Level) (narrowed bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	narrowed = l.rank() < p.level.rank()
	p.level = l
	return narrowed
}

// addAllow and addDeny append an entry; they never narrow a policy by themselves (a deny is followed by a sweep).
func (p *Policy) addAllow(r Rule) { p.mu.Lock(); p.allow = append(p.allow, r); p.mu.Unlock() }
func (p *Policy) addDeny(r Rule)  { p.mu.Lock(); p.deny = append(p.deny, r); p.mu.Unlock() }

// FiltersNames reports whether the DNS filter answers only allowed names (levels tool and safe).
func (p *Policy) FiltersNames() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.filtersNames()
}

// refusedName returns why the DNS filter refuses name, or "" when the name may be resolved.
func (p *Policy) refusedName(name string) string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	switch {
	case p.nameDenied(name):
		return "denied by egress_deny"
	case p.filtersNames() && !p.nameAllowed(name):
		return "not in the tool set"
	}
	return ""
}

// classify returns how the first blocked range containing a blocks it, and why.
func classify(a netip.Addr) (rangeClass, string) {
	for _, r := range blockedRanges {
		if r.prefix.Contains(a) {
			return r.class, r.why
		}
	}
	return classNone, ""
}

// evaluate applies steps 2 to 4 of the policy to an address that is not always blocked. names are the host names
// the address was handed out for; live says whether that grant has not lapsed.
func (p *Policy) evaluate(a netip.Addr, names []string, live bool, class rangeClass, why string) error {
	for _, r := range p.deny {
		if r.MatchAddr(a) || anyName(names, r.MatchName) {
			return &BlockedError{a, "denied by egress_deny"}
		}
	}
	for _, r := range p.allow {
		if r.MatchAddr(a) || anyName(names, r.MatchName) {
			return nil
		}
	}
	switch p.level {
	case LevelInternet:
		if class == classPrivate {
			return &BlockedError{a, why}
		}
		return nil
	case LevelLan:
		return nil
	}
	// tool and safe: only an address handed out, by a live grant, for a name that is still allowed, and never a
	// private one
	if class == classPrivate {
		return &BlockedError{a, why}
	}
	if live && anyName(names, p.nameAllowed) {
		return nil
	}
	return &BlockedError{a, "direct address at level " + string(p.level)}
}

func anyName(names []string, match func(string) bool) bool {
	for _, n := range names {
		if match(n) {
			return true
		}
	}
	return false
}

// filtersNames reports whether the DNS filter answers only allowed names: levels tool and safe. The caller holds mu.
func (p *Policy) filtersNames() bool { return p.level == LevelTool || p.level == LevelSafe }

// nameAllowed reports whether host (lowercase, no trailing dot) is in the tool set or named by an allow entry. The
// caller holds mu.
func (p *Policy) nameAllowed(host string) bool {
	for _, r := range p.names {
		if r.MatchName(host) {
			return true
		}
	}
	for _, r := range p.allow {
		if r.MatchName(host) {
			return true
		}
	}
	return false
}

// nameDenied reports whether a deny entry names host. The caller holds mu.
func (p *Policy) nameDenied(host string) bool {
	for _, r := range p.deny {
		if r.MatchName(host) {
			return true
		}
	}
	return false
}

// Control is a net.Dialer.Control function: it runs after name resolution, on the exact socket address about to
// be connected, and fails the connection before any packet is sent if the policy forbids it.
func (p *Policy) Control(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("cannot parse dial address %q: %w", address, err) // fail closed
	}
	return p.Check(ap.Addr())
}
