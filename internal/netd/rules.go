package netd

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Level is how much of the internet the sandbox may reach. The levels are ordered from narrowest to widest.
type Level string

const (
	LevelTool     Level = "tool"     // the tool set's names, and addresses explicitly allowed
	LevelSafe     Level = "safe"     // the tool set plus the curated safe set
	LevelInternet Level = "internet" // any public address
	LevelLan      Level = "lan"      // internet plus the private ranges (RFC 1918, CGNAT, link-local)
)

// DefaultLevel is the level of a session that names none: the sandbox reaches only what its tool needs.
const DefaultLevel = LevelTool

// ParseLevel accepts the four level names and nothing else.
func ParseLevel(s string) (Level, error) {
	switch l := Level(s); l {
	case LevelTool, LevelSafe, LevelInternet, LevelLan:
		return l, nil
	}
	return "", fmt.Errorf("%q is not an egress level; use tool, safe, internet or lan", s)
}

// Rank orders the levels from narrowest (tool, 0) to widest (lan, 3); an unknown level has rank -1.
func (l Level) Rank() int { return l.rank() }

// Below returns the level one step narrower than l, and false for tool, which has none.
func (l Level) Below() (Level, bool) {
	switch l {
	case LevelLan:
		return LevelInternet, true
	case LevelInternet:
		return LevelSafe, true
	case LevelSafe:
		return LevelTool, true
	}
	return "", false
}

// rank orders the levels: a higher rank is a wider policy.
func (l Level) rank() int {
	switch l {
	case LevelTool:
		return 0
	case LevelSafe:
		return 1
	case LevelInternet:
		return 2
	case LevelLan:
		return 3
	}
	return -1
}

// Rule is one allow or deny entry: a host name (exact, or *.suffix for its subdomains), or an IPv4 address or
// CIDR range. Text is the entry as written.
type Rule struct {
	Text   string
	Name   string       // host name, lowercase, without the leading "*." of a wildcard; empty for an address rule
	Wild   bool         // *.Name: subdomains of Name, not Name itself
	Prefix netip.Prefix // address rule: the address or range; a single address is a /32
}

// IsName reports whether the rule names hosts (rather than addresses).
func (r Rule) IsName() bool { return r.Name != "" }

// MatchName reports whether host, a lowercase name without a trailing dot, is covered by the rule.
func (r Rule) MatchName(host string) bool {
	switch {
	case !r.IsName():
		return false
	case r.Wild:
		return strings.HasSuffix(host, "."+r.Name)
	}
	return host == r.Name
}

// MatchAddr reports whether addr is covered by an address rule.
func (r Rule) MatchAddr(addr netip.Addr) bool {
	return !r.IsName() && r.Prefix.Contains(addr.Unmap())
}

// Private reports whether the rule is an address or range that lies wholly inside one private range: the only kind of
// entry that opens private addresses.
func (r Rule) Private() bool {
	return r.inside(classPrivate) != ""
}

// OverlapsPrivate reports whether an address rule covers any private address.
func (r Rule) OverlapsPrivate() bool {
	for _, b := range blockedRanges {
		if !r.IsName() && b.class == classPrivate && b.prefix.Overlaps(r.Prefix) {
			return true
		}
	}
	return false
}

// inside returns the description of a range of class c that holds the whole address rule, or "".
func (r Rule) inside(c rangeClass) string {
	for _, b := range blockedRanges {
		if !r.IsName() && b.class == c && b.prefix.Bits() <= r.Prefix.Bits() && b.prefix.Contains(r.Prefix.Addr()) {
			return b.why
		}
	}
	return ""
}

// AllowNote is what the user should know about an allow entry that opens less than it seems to, or "". host are the
// host's own addresses.
func (r Rule) AllowNote(host []netip.Addr) string {
	if why := r.inside(classAlways); why != "" {
		return "opens nothing: " + why + " is refused at every level"
	}
	if !r.IsName() && r.Prefix.IsSingleIP() && slices.Contains(host, r.Prefix.Addr()) {
		return "opens nothing: it is an address of this machine; open a port of it with isolait allow port"
	}
	if r.OverlapsPrivate() && !r.Private() {
		return "does not open the private addresses it covers; list a range that lies wholly inside a private one"
	}
	return ""
}

// ParseRule parses one list entry strictly: a lowercase host name (exact or *.suffix), an IPv4 address or an IPv4
// CIDR range. Schemes, ports, paths, IPv6, uppercase letters and a trailing dot are errors, each named.
func ParseRule(s string) (Rule, error) {
	bad := func(why string) error { return fmt.Errorf("egress entry %q: %s", s, why) }
	switch {
	case s == "":
		return Rule{}, bad("the entry is empty")
	case strings.Contains(s, "://"):
		return Rule{}, bad("schemes are not allowed; write the host name or the address alone")
	case strings.ContainsAny(s, " \t"):
		return Rule{}, bad("spaces are not allowed")
	case s != strings.ToLower(s):
		return Rule{}, bad("must be lowercase")
	}
	if strings.Contains(s, "/") {
		addr, _, _ := strings.Cut(s, "/")
		if _, err := netip.ParseAddr(addr); err != nil {
			return Rule{}, bad("paths are not allowed; a rule is a host name, an address or a CIDR range")
		}
		p, err := netip.ParsePrefix(s)
		switch {
		case err != nil:
			return Rule{}, bad("not a valid CIDR range (like 203.0.113.0/24)")
		case !p.Addr().Is4():
			return Rule{}, bad("IPv6 is not supported")
		case p.Masked() != p:
			return Rule{}, bad(fmt.Sprintf("has bits set beyond its prefix; write %s", p.Masked()))
		}
		return Rule{Text: s, Prefix: p}, nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if !a.Is4() {
			return Rule{}, bad("IPv6 is not supported")
		}
		return Rule{Text: s, Prefix: netip.PrefixFrom(a, 32)}, nil
	}
	if strings.Contains(s, ":") {
		return Rule{}, bad("port rules are not supported; an entry is a host name, an address or a CIDR range, without a port")
	}
	name, wild := s, false
	if strings.HasPrefix(name, "*.") {
		name, wild = name[2:], true
	}
	if why := checkHostName(name); why != "" {
		return Rule{}, bad(why)
	}
	return Rule{Text: s, Name: name, Wild: wild}, nil
}

// checkHostName returns why s is not a plain host name, or "" when it is one.
func checkHostName(s string) string {
	switch {
	case strings.Contains(s, "*"):
		return "a wildcard is allowed only as a leading *."
	case s == "":
		return "the host name is empty"
	case strings.HasSuffix(s, "."):
		return "a trailing dot is not allowed"
	case len(s) > 253:
		return "the host name is longer than 253 characters"
	}
	for _, label := range strings.Split(s, ".") {
		switch {
		case label == "":
			return "a host name has an empty label"
		case len(label) > 63:
			return "a label is longer than 63 characters"
		case label[0] == '-' || label[len(label)-1] == '-':
			return "a label starts or ends with a hyphen"
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Sprintf("the character %q is not allowed in a host name", c)
			}
		}
	}
	return ""
}

// userContent are platforms where anyone can publish under a shared suffix. A wildcard entry for one of them would
// let the sandbox send data to, or fetch data from, content a stranger controls, so it is refused unless the
// global config names the entry in egress_allow_wildcards_ok. The list is data; extend it here.
var userContent = []string{
	"github.io", "pages.dev", "netlify.app", "herokuapp.com", "vercel.app", "s3.amazonaws.com",
	"blob.core.windows.net", "appspot.com", "workers.dev", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
}

// UserContentRefusal returns why a wildcard allow entry is refused, or "" when it is acceptable. Exact host names
// are never refused here: naming one site is the user's own statement. A wildcard that covers a whole top-level
// domain (*.com) is refused too.
func UserContentRefusal(r Rule) string {
	if !r.IsName() || !r.Wild {
		return ""
	}
	if !strings.Contains(r.Name, ".") {
		return "it covers every name under a top-level domain"
	}
	for _, u := range userContent {
		if r.Name == u || strings.HasSuffix(r.Name, "."+u) {
			return "anyone can publish content under " + u
		}
	}
	return ""
}

// AnyoneCanPublish returns the platform that the host name belongs to when strangers can put content there, or "".
func AnyoneCanPublish(name string) string {
	for _, u := range userContent {
		if name == u || strings.HasSuffix(name, "."+u) {
			return u
		}
	}
	return ""
}

// CheckAllowEntry is the refusal of a user-supplied allow entry: nil when it may be used, otherwise an error
// that names the entry, the reason and the way to accept it. overrides is egress_allow_wildcards_ok.
func CheckAllowEntry(r Rule, overrides []string) error {
	why := UserContentRefusal(r)
	if why == "" {
		return nil
	}
	for _, o := range overrides {
		if o == r.Text {
			return nil
		}
	}
	return fmt.Errorf("egress_allow entry %q is refused: %s, so data sent to it or fetched from it is not under your control. "+
		"Name the exact host instead, or list the entry in egress_allow_wildcards_ok in the global config", r.Text, why)
}
