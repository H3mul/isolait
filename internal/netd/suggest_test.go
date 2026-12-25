package netd

import (
	"strings"
	"testing"
	"time"
)

// A recording of a session: a provider's name, an unknown name, a user-content name, a name that shares an address with
// the provider's, a user-content-free mirror and a direct address.
func suggestFixture() []Learned {
	t0 := time.Unix(0, 0)
	return []Learned{
		{Kind: "dns", What: "api.anthropic.com", Addrs: []string{"198.51.1.1"}, Count: 3, First: t0, Last: t0},
		{Kind: "dns", What: "internal.example.com", Addrs: []string{"198.51.2.2"}, Count: 1, First: t0, Last: t0},
		{Kind: "dns", What: "foo.github.io", Addrs: []string{"198.51.3.3"}, Count: 1, First: t0, Last: t0},
		{Kind: "dns", What: "pypi.org", Addrs: []string{"198.51.4.4"}, Count: 2, First: t0, Last: t0},
		{Kind: "dns", What: "mirror.example", Addrs: []string{"198.51.4.4"}, Count: 1, First: t0, Last: t0},
		{Kind: "connect", What: "203.0.113.7:443", Count: 1, First: t0, Last: t0},
	}
}

// Providers come first (matched by their hosts), then exact names; user-content, ambiguous and direct entries are
// listed in comments, never as active entries.
func TestSuggestPutsProvidersFirstAndNamesExactly(t *testing.T) {
	cat, err := NewCatalog(nil)
	if err != nil {
		t.Fatal(err)
	}
	out := Suggest(suggestFixture(), cat, "tool", "abc-123")
	for _, want := range []string{
		`egress = "tool"`,
		`egress_providers = ["anthropic", "pypi"]`,
		`egress_allow = ["internal.example.com"]`,
		"# not suggested (user-content platform): foo.github.io",
		"# seen but ambiguous (shares an address with a covered name): mirror.example",
		"#   cidr:203.0.113.7/32",
		"session abc-123",
		"paste into your own policy for the project (isolait workspace edit)", "~/.config/isolait/profiles/<name>/profile.toml",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("suggestion lacks %q:\n%s", want, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "egress_allow") && strings.Contains(line, "github.io") {
			t.Errorf("a user-content name is an active entry: %s", line)
		}
	}
}

// At level safe the safe set is part of the level: its providers are not selected, and their names are not listed.
func TestSuggestForSafeLeavesTheSafeSetToTheLevel(t *testing.T) {
	cat, err := NewCatalog(nil)
	if err != nil {
		t.Fatal(err)
	}
	out := Suggest(suggestFixture(), cat, "safe", "x")
	if !strings.Contains(out, `egress = "safe"`) || !strings.Contains(out, `egress_providers = ["anthropic"]`) {
		t.Errorf("safe suggestion:\n%s", out)
	}
	if strings.Contains(out, "pypi") {
		t.Errorf("a safe-set provider is selected at safe:\n%s", out)
	}
}
