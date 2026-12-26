package netd

import (
	"strings"
	"testing"
)

// The shipped table must satisfy every rule of the design, and the tool table must name only real providers.
func TestShippedProvidersAreValid(t *testing.T) {
	c, err := NewCatalog(nil)
	if err != nil {
		t.Fatalf("the shipped provider data is invalid: %v", err)
	}
	for _, n := range c.Names() {
		p, _ := c.Lookup(n)
		if p.Source != "shipped" || p.Description == "" || len(p.Hosts) == 0 {
			t.Errorf("provider %s: %+v", n, p)
		}
		for _, h := range p.Hosts {
			if why := hostRefusal(h); why != "" {
				t.Errorf("provider %s holds %s: %s", n, h.Text, why)
			}
			for _, any := range []string{"githubusercontent.com", "codeload.github.com", "gist.github.com"} { // serve what anyone publishes
				if (h.Text == any || strings.HasSuffix(h.Text, "."+any)) && n != "github" {
					t.Errorf("provider %s holds %s, which only the github set may", n, h.Text)
				}
			}
			if h.MatchName("mcp-proxy.anthropic.com") {
				t.Errorf("provider %s opens the connectors of the account", n)
			}
		}
	}
	if p, _ := c.Lookup("anthropic"); !coveredBy("platform.claude.com", []*Provider{p}) {
		t.Error("the anthropic set lacks platform.claude.com: a login ends when its token expires")
	}
	want := map[string]string{"claude": "anthropic", "codex": "openai", "gemini": "google-ai", "opencode": "openrouter"}
	for cmd, prov := range want {
		if names, ok := c.ShippedTools(cmd); !ok || len(names) != 1 || names[0] != prov {
			t.Errorf("tool %s maps to %v, want %s", cmd, names, prov)
		}
	}
	if got := strings.Join(c.SafeSet(), ","); got != "crates,docs,github,go-proxy,npm,pypi,search" {
		t.Errorf("safe set = %s", got)
	}
}

// Each rule of the design is enforced: a definition that breaks one is refused, and the error names the provider.
func TestProviderRulesRefuseBadDefinitions(t *testing.T) {
	bad := []struct {
		name string
		def  ProviderDef
		want string
	}{
		{"no description", ProviderDef{Name: "corp", Hosts: []string{"corp.example"}}, "description is required"},
		{"no hosts", ProviderDef{Name: "corp", Description: "x"}, "no hosts"},
		{"level name", ProviderDef{Name: "lan", Description: "x", Hosts: []string{"a.example"}}, "is an egress level"},
		{"name with prefix", ProviderDef{Name: "host:corp", Description: "x", Hosts: []string{"a.example"}}, "lowercase letters"},
		{"uppercase name", ProviderDef{Name: "Corp", Description: "x", Hosts: []string{"a.example"}}, "lowercase letters"},
		{"scheme", ProviderDef{Name: "corp", Description: "x", Hosts: []string{"https://a.example"}}, "schemes"},
		{"port", ProviderDef{Name: "corp", Description: "x", Hosts: []string{"a.example:443"}}, "port rules"},
		{"address", ProviderDef{Name: "corp", Description: "x", Hosts: []string{"203.0.113.7"}}, "is an address"},
		{"single label", ProviderDef{Name: "corp", Description: "x", Hosts: []string{"localhost"}}, "needs a dot"},
		{"wildcard over TLD", ProviderDef{Name: "corp", Description: "x", Hosts: []string{"*.com"}}, "needs a dot"},
		{"wildcard over public suffix", ProviderDef{Name: "corp", Description: "x", Hosts: []string{"*.co.uk"}}, "public suffix"},
		{"exact user-content site", ProviderDef{Name: "corp", Description: "x", Hosts: []string{"someone.github.io"}}, "anyone can publish"},
		{"wildcard user-content", ProviderDef{Name: "corp", Description: "x", Hosts: []string{"*.pages.dev"}}, "anyone can publish"},
		{"extension with user-content", ProviderDef{Name: "anthropic", Hosts: []string{"*.github.io"}}, "anyone can publish"},
		{"extension with nothing", ProviderDef{Name: "anthropic"}, "no hosts to add"},
	}
	for _, tc := range bad {
		_, err := NewCatalog([]ProviderDef{tc.def})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", tc.name, err, tc.want)
		}
	}
}

// A user may add a provider, and extend a shipped one, and the result says where each came from.
func TestUserProvidersAndExtensions(t *testing.T) {
	c, err := NewCatalog([]ProviderDef{
		{Name: "corp", Description: "the company's model gateway", Hosts: []string{"llm.corp.example", "*.corp.example"}},
		{Name: "anthropic", Hosts: []string{"proxy.corp.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	corp, _ := c.Lookup("corp")
	if corp.Source != "user" || len(corp.Hosts) != 2 || corp.Safe {
		t.Errorf("user provider: %+v", corp)
	}
	an, _ := c.Lookup("anthropic")
	if an.Source != "extended" || len(an.Hosts) != 5 || an.Description == "" {
		t.Errorf("extended provider: %+v", an)
	}
	if _, err := c.Resolve([]string{"nope"}); err == nil || !strings.Contains(err.Error(), "known providers: anthropic") {
		t.Errorf("an unknown provider: %v", err)
	}
}

// BaseURLHosts accepts an https URL, ignores its port and path with a notice, and refuses everything else.
func TestBaseURLHosts(t *testing.T) {
	hosts, notices := BaseURLHosts(map[string]string{
		"ANTHROPIC_BASE_URL":  "https://llm.corp.example/v1",
		"OPENAI_API_BASE":     "https://Gateway.Corp.Example:8443/openai",
		"GEMINI_BASE_URL":     "http://plain.example/",
		"OPENROUTER_API_BASE": "https://someone.github.io/",
		"AIDER_BASE_URL":      "https://203.0.113.7/",
		"HOME_BASE_URL":       "not a url",
		"PATH":                "https://ignored.example/", // not a base-URL name: never read
	})
	if got := strings.Join(hosts, ","); got != "llm.corp.example,gateway.corp.example" {
		t.Errorf("hosts = %s", got)
	}
	all := strings.Join(notices, "\n")
	for _, want := range []string{"ANTHROPIC_BASE_URL adds host llm.corp.example", "port 8443 is ignored",
		"GEMINI_BASE_URL is not an https://", "OPENROUTER_API_BASE names someone.github.io, refused",
		"AIDER_BASE_URL names \"203.0.113.7\", which is not a host name", "HOME_BASE_URL is not an https://"} {
		if !strings.Contains(all, want) {
			t.Errorf("notices lack %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "ignored.example") {
		t.Error("a variable that is not a base-URL name was read")
	}
}

// The accepted forms of a base-URL variable and what each yields: a host (lowercased, credentials and path dropped),
// or a notice and no host. Only lowercase https:// URLs whose host is a host name are accepted.
func TestBaseURLAcceptedForms(t *testing.T) {
	cases := []struct {
		value  string
		host   string // "" means no host is added
		notice string // a substring the notice must contain; "" means no notice
	}{
		{"https://a.example", "a.example", ""},
		{"https://a.example/", "a.example", ""},
		{"https://a.example/v1?key=x", "a.example", ""},
		{"https://user:secret@a.example/v1", "a.example", ""},
		{"https://A.Example/", "a.example", ""},
		{"https://a.example:443/v1", "a.example", "port 443 is ignored"},
		{"https://a.example./", "", "not a host name"},
		{"https:/a.example", "", "not an https:// URL"},
		{"HTTPS://a.example/", "", "not an https:// URL"},
		{"https://", "", "not a host name"},
		{"https://[2001:db8::1]/", "", "not a host name"},
		{"https://203.0.113.7/", "", "not a host name"},
		{"https://someone.github.io/", "", "refused"},
		{"ftp://a.example/", "", "not an https:// URL"},
	}
	for _, tc := range cases {
		hosts, notices := BaseURLHosts(map[string]string{"X_BASE_URL": tc.value})
		switch {
		case tc.host == "" && len(hosts) != 0:
			t.Errorf("%q added %v", tc.value, hosts)
		case tc.host != "" && (len(hosts) != 1 || hosts[0] != tc.host):
			t.Errorf("%q added %v, want %s", tc.value, hosts, tc.host)
		}
		all := strings.Join(notices, "\n")
		switch {
		case tc.notice == "" && len(notices) != 1: // exactly the "adds host" notice
			t.Errorf("%q: notices %q, want one", tc.value, all)
		case tc.notice != "" && !strings.Contains(all, tc.notice):
			t.Errorf("%q: notices %q lack %q", tc.value, all, tc.notice)
		}
	}
}
