package netd

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Suggest turns a learn-mode recording into the smallest policy that would have let the same traffic through at level
// (tool or safe), as TOML ready to paste. Providers come first: a recorded name that a provider's host covers selects
// the provider. Names no provider covers become exact egress_allow entries, except user-content names (never suggested),
// names that share an address with a name the policy already allows (ambiguous, listed in a comment) and direct
// addresses (listed as cidr: candidates in comments with a warning). sid names the session in the header.
func Suggest(recs []Learned, cat *Catalog, level, sid string) string {
	var names []string
	addrOf := map[string][]string{} // address -> names that were answered with it
	var direct []string             // addresses connected to with no name
	for _, r := range recs {
		switch r.Kind {
		case "dns":
			names = append(names, r.What)
			for _, a := range r.Addrs {
				addrOf[a] = append(addrOf[a], r.What)
			}
		case "connect":
			if r.Name == "" {
				addr, _, _ := strings.Cut(r.What, ":")
				direct = append(direct, addr)
			}
		}
	}
	sort.Strings(names)
	names = dedupe(names)
	sort.Strings(direct)
	direct = dedupe(direct)

	// which providers cover each recorded name, and which names are covered at all
	providerOf := func(n string) []*Provider {
		var out []*Provider
		for _, pn := range cat.Names() {
			p, _ := cat.Lookup(pn)
			for _, h := range p.Hosts {
				if h.MatchName(n) {
					out = append(out, p)
					break
				}
			}
		}
		return out
	}
	selected := map[string]bool{}
	covered := map[string]bool{}
	for _, n := range names {
		if userContentOf(n) != "" {
			continue
		}
		for _, p := range providerOf(n) {
			// at level safe the safe set is part of the level, so only the other providers are selected
			if level == string(LevelSafe) && p.Safe {
				covered[n] = true
				continue
			}
			selected[p.Name] = true
			covered[n] = true
		}
	}
	var providers []string
	for _, n := range cat.Names() {
		if selected[n] {
			providers = append(providers, n)
		}
	}

	// the names the policy must allow directly: not covered by a selected or free provider, not user content, and not
	// sharing an address with a name that is covered (that address would be reachable through the covered name)
	coveredAddr := map[string]bool{}
	for _, n := range names {
		if covered[n] {
			for a, ns := range addrOf {
				for _, x := range ns {
					if x == n {
						coveredAddr[a] = true
					}
				}
			}
		}
	}
	var allow, ambiguous, refused []string
	for _, n := range names {
		switch {
		case covered[n]:
		case userContentOf(n) != "":
			refused = append(refused, n)
		case sharesAddress(addrOf, n, coveredAddr):
			ambiguous = append(ambiguous, n)
		default:
			allow = append(allow, n)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# suggested policy from the learn-mode recording of session %s (level %s)\n", sid, level)
	b.WriteString("# paste into your own policy for the project (isolait workspace edit), ~/.config/isolait/profiles/<name>/profile.toml (a profile)\n# or .isolait/config (a trusted workspace config, which cannot open private addresses)\n")
	fmt.Fprintf(&b, "egress = %q\n", level)
	if len(providers) > 0 {
		fmt.Fprintf(&b, "egress_providers = %s\n", quoteList(providers))
	}
	if len(allow) > 0 {
		fmt.Fprintf(&b, "egress_allow = %s\n", quoteList(allow))
	}
	if len(refused) > 0 {
		fmt.Fprintf(&b, "# not suggested (user-content platform): %s\n", strings.Join(refused, ", "))
	}
	if len(ambiguous) > 0 {
		fmt.Fprintf(&b, "# seen but ambiguous (shares an address with a covered name): %s\n", strings.Join(ambiguous, ", "))
	}
	if len(direct) > 0 {
		b.WriteString("# address only, no name (a direct address is a stronger statement than a name; review before use):\n")
		for _, a := range direct {
			if ip, err := netip.ParseAddr(a); err == nil {
				fmt.Fprintf(&b, "#   cidr:%s/32\n", ip)
			}
		}
	}
	return b.String()
}

// sharesAddress reports whether name n was answered with an address that a covered name was also answered with.
func sharesAddress(addrOf map[string][]string, n string, coveredAddr map[string]bool) bool {
	for a, ns := range addrOf {
		for _, x := range ns {
			if x == n && coveredAddr[a] {
				return true
			}
		}
	}
	return false
}

func quoteList(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = fmt.Sprintf("%q", x)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func dedupe(xs []string) []string {
	var out []string
	for i, x := range xs {
		if i == 0 || xs[i-1] != x {
			out = append(out, x)
		}
	}
	return out
}
