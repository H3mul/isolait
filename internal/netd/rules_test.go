package netd

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParseLevel(t *testing.T) {
	for _, s := range []string{"tool", "safe", "internet", "lan"} {
		if l, err := ParseLevel(s); err != nil || string(l) != s {
			t.Errorf("ParseLevel(%q) = %q, %v", s, l, err)
		}
	}
	for _, s := range []string{"", "Tool", "all", "lan ", "public"} {
		if _, err := ParseLevel(s); err == nil {
			t.Errorf("ParseLevel(%q) accepted", s)
		}
	}
	if DefaultLevel != LevelTool {
		t.Errorf("the default level is %s, want tool", DefaultLevel)
	}
	if !(LevelTool.rank() < LevelSafe.rank() && LevelSafe.rank() < LevelInternet.rank() && LevelInternet.rank() < LevelLan.rank()) {
		t.Error("levels are not ordered tool < safe < internet < lan")
	}
}

func TestParseRuleAccepts(t *testing.T) {
	tests := []struct {
		in     string
		name   string // host rule: expected name
		wild   bool
		prefix string // address rule: expected prefix
	}{
		{in: "example.com", name: "example.com"},
		{in: "*.example.com", name: "example.com", wild: true},
		{in: "a-b.example.co.uk", name: "a-b.example.co.uk"},
		{in: "localhost", name: "localhost"},
		{in: "x1.9lives.example", name: "x1.9lives.example"},
		{in: "203.0.113.7", prefix: "203.0.113.7/32"},
		{in: "203.0.113.0/24", prefix: "203.0.113.0/24"},
		{in: "10.0.0.0/8", prefix: "10.0.0.0/8"},
	}
	for _, tc := range tests {
		r, err := ParseRule(tc.in)
		if err != nil {
			t.Errorf("%q refused: %v", tc.in, err)
			continue
		}
		if r.Text != tc.in {
			t.Errorf("%q: Text %q", tc.in, r.Text)
		}
		if tc.prefix != "" {
			if r.IsName() || r.Prefix.String() != tc.prefix {
				t.Errorf("%q: prefix %v, want %s", tc.in, r.Prefix, tc.prefix)
			}
			continue
		}
		if !r.IsName() || r.Name != tc.name || r.Wild != tc.wild {
			t.Errorf("%q: name %q wild %v, want %q wild %v", tc.in, r.Name, r.Wild, tc.name, tc.wild)
		}
	}
}

func TestParseRuleRejects(t *testing.T) {
	tests := []struct {
		in   string
		want string // a fragment of the error, naming the form
	}{
		{"", "empty"},
		{"https://example.com", "schemes"},
		{"http://203.0.113.7", "schemes"},
		{"example.com:8443", "port rules are not supported"},
		{"203.0.113.7:443", "port rules are not supported"},
		{"example.com/path", "paths are not allowed"},
		{"example.com/", "paths are not allowed"},
		{"Example.com", "lowercase"},
		{"*.Example.com", "lowercase"},
		{"example com", "spaces"},
		{"example.com.", "trailing dot"},
		{"203.0.113.0/33", "not a valid CIDR"},
		{"203.0.113.0/", "not a valid CIDR"},
		{"203.0.113.1/24", "bits set beyond its prefix"},
		{"2001:db8::/32", "IPv6 is not supported"},
		{"2001:db8::1", "IPv6 is not supported"},
		{"*example.com", "wildcard is allowed only"},
		{"*.", "host name is empty"},
		{"ex*ample.com", "wildcard is allowed only"},
		{"*.*.example.com", "wildcard is allowed only"},
		{"a..b", "empty label"},
		{"-bad.example", "hyphen"},
		{"bad-.example", "hyphen"},
		{"under_score.example", "not allowed in a host name"},
		{"bad!.example", "not allowed in a host name"},
		{"*." + strings.Repeat("a", 64) + ".com", "longer than 63"},
		{strings.Repeat("a.", 130) + "com", "longer than 253"},
	}
	for _, tc := range tests {
		_, err := ParseRule(tc.in)
		if err == nil {
			t.Errorf("%q accepted", tc.in)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: error %q, want it to say %q", tc.in, err, tc.want)
		}
		if !strings.Contains(err.Error(), tc.in) && tc.in != "" {
			t.Errorf("%q: the error %q does not name the entry", tc.in, err)
		}
	}
}

func TestRuleMatching(t *testing.T) {
	exact, _ := ParseRule("example.com")
	wild, _ := ParseRule("*.example.com")
	ip, _ := ParseRule("203.0.113.7")
	cidr, _ := ParseRule("203.0.113.0/24")
	for host, want := range map[string]bool{"example.com": true, "api.example.com": false, "example.com.evil.net": false} {
		if exact.MatchName(host) != want {
			t.Errorf("exact example.com matches %q: %v, want %v", host, !want, want)
		}
	}
	for host, want := range map[string]bool{"api.example.com": true, "a.b.example.com": true, "example.com": false, "badexample.com": false, "example.com.x": false} {
		if wild.MatchName(host) != want {
			t.Errorf("*.example.com matches %q: %v, want %v", host, !want, want)
		}
	}
	if !ip.MatchAddr(netip.MustParseAddr("203.0.113.7")) || ip.MatchAddr(netip.MustParseAddr("203.0.113.8")) {
		t.Error("a single address rule matches only that address")
	}
	if !cidr.MatchAddr(netip.MustParseAddr("203.0.113.200")) || cidr.MatchAddr(netip.MustParseAddr("203.0.114.1")) {
		t.Error("a CIDR rule matches its range only")
	}
	if exact.MatchAddr(netip.MustParseAddr("203.0.113.7")) || ip.MatchName("203.0.113.7") {
		t.Error("a name rule matches no address and an address rule no name")
	}
}

func TestUserContentWildcardsAreRefused(t *testing.T) {
	refused := []string{
		"*.github.io", "*.pages.dev", "*.netlify.app", "*.herokuapp.com", "*.vercel.app",
		"*.s3.amazonaws.com", "*.blob.core.windows.net", "*.appspot.com", "*.workers.dev",
		"*.ngrok.io", "*.ngrok-free.app", "*.trycloudflare.com",
		"*.user.github.io", // below a user-content suffix
		"*.com", "*.org",   // a whole top-level domain
	}
	for _, in := range refused {
		r, err := ParseRule(in)
		if err != nil {
			t.Fatalf("%q does not parse: %v", in, err)
		}
		if UserContentRefusal(r) == "" {
			t.Errorf("%q is not refused", in)
		}
		if err := CheckAllowEntry(r, nil); err == nil || !strings.Contains(err.Error(), in) || !strings.Contains(err.Error(), "egress_allow_wildcards_ok") {
			t.Errorf("%q: refusal %v must name the entry and the override key", in, err)
		}
		if err := CheckAllowEntry(r, []string{in}); err != nil {
			t.Errorf("%q: the override did not accept it: %v", in, err)
		}
	}
	accepted := []string{"*.github.com", "*.example.com", "github.io", "api.github.io", "*.co.uk", "github.io.example.com"}
	for _, in := range accepted {
		r, _ := ParseRule(in)
		if err := CheckAllowEntry(r, nil); err != nil {
			t.Errorf("%q refused: %v", in, err)
		}
	}
	// an override names one entry only
	r, _ := ParseRule("*.pages.dev")
	if err := CheckAllowEntry(r, []string{"*.netlify.app"}); err == nil {
		t.Error("an override for another entry accepted *.pages.dev")
	}
}
