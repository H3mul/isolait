package netd

import (
	"bytes"
	_ "embed"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
)

// Provider is a named endpoint set: the hosts a tool or a service needs, with a description. Shipped providers come
// from providers.toml; a user adds or extends them in the global config.
type Provider struct {
	Name        string
	Description string
	Hosts       []Rule // host names only (exact or *.suffix), validated
	Safe        bool   // member of the curated safe set (shipped providers only)
	Source      string // "shipped", "extended" (a user added hosts to a shipped set) or "user"
}

// ProviderDef is a user's provider definition from the global config. A name the shipped table has extends it: its
// hosts are added and the description is kept (it may be left empty).
type ProviderDef struct {
	Name        string
	Description string
	Hosts       []string
}

// Catalog is the provider table in force: the shipped sets with the user's additions and extensions applied, and the
// shipped command-to-provider table.
type Catalog struct {
	providers map[string]*Provider
	tools     map[string][]string // shipped: command basename -> provider names
}

//go:embed providers.toml
var shippedProvidersTOML []byte

type providerFile struct {
	Provider      map[string]providerToml `toml:"provider"`
	ToolProviders map[string][]string     `toml:"tool_providers"`
}

type providerToml struct {
	Description string   `toml:"description"`
	Hosts       []string `toml:"hosts"`
	Safe        bool     `toml:"safe"`
}

// NewCatalog returns the shipped catalog (nil defs) with the user's definitions applied. Every rule of the provider data is
// checked here: a bad shipped file or a bad user definition fails with the name of the provider and the rule.
func NewCatalog(defs []ProviderDef) (*Catalog, error) {
	var f providerFile
	dec := toml.NewDecoder(bytes.NewReader(shippedProvidersTOML))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("netd: providers.toml: %w", err)
	}
	c := &Catalog{providers: map[string]*Provider{}, tools: map[string][]string{}}
	for name, pt := range f.Provider {
		p, err := newProvider(name, pt.Description, pt.Hosts, pt.Safe, "shipped")
		if err != nil {
			return nil, fmt.Errorf("netd: providers.toml: %w", err)
		}
		c.providers[name] = p
	}
	for cmd, names := range f.ToolProviders {
		if cmd == "" || strings.ContainsAny(cmd, "/ \t") {
			return nil, fmt.Errorf("netd: providers.toml: tool_providers key %q is not a command name", cmd)
		}
		for _, n := range names {
			if _, ok := c.providers[n]; !ok {
				return nil, fmt.Errorf("netd: providers.toml: tool_providers %s: unknown provider %q", cmd, n)
			}
		}
		c.tools[cmd] = names
	}
	for _, d := range defs {
		if err := c.add(d); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// add applies one user definition: an extension of a shipped set, or a new provider.
func (c *Catalog) add(d ProviderDef) error {
	if old, ok := c.providers[d.Name]; ok {
		if len(d.Hosts) == 0 {
			return fmt.Errorf("egress_provider.%s: no hosts to add to %s", d.Name, d.Name)
		}
		extra, err := parseHosts(d.Name, d.Hosts)
		if err != nil {
			return err
		}
		old.Hosts = append(old.Hosts, extra...)
		old.Source = "extended"
		return nil
	}
	p, err := newProvider(d.Name, d.Description, d.Hosts, false, "user")
	if err != nil {
		return fmt.Errorf("egress_provider.%s: %w", d.Name, err)
	}
	c.providers[d.Name] = p
	return nil
}

// levelNames are the words an egress level takes; a provider may not share one, so a name is never ambiguous.
var levelNames = map[string]bool{"tool": true, "safe": true, "internet": true, "lan": true}

var providerNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// newProvider validates one provider's data against the rules of the design: the name, a description, host names in
// the list grammar, no user-content platform, no wildcard above a registrable domain.
func newProvider(name, description string, hosts []string, safe bool, source string) (*Provider, error) {
	switch {
	case !providerNameRe.MatchString(name):
		return nil, fmt.Errorf("provider %q: the name must be 1 to 32 lowercase letters, digits or '-', starting with a letter", name)
	case levelNames[name]:
		return nil, fmt.Errorf("provider %q: the name is an egress level", name)
	case strings.TrimSpace(description) == "":
		return nil, fmt.Errorf("provider %s: a description is required", name)
	case len(hosts) == 0:
		return nil, fmt.Errorf("provider %s: no hosts", name)
	}
	rules, err := parseHosts(name, hosts)
	if err != nil {
		return nil, err
	}
	return &Provider{Name: name, Description: description, Hosts: rules, Safe: safe, Source: source}, nil
}

// parseHosts validates host patterns of one provider.
func parseHosts(name string, hosts []string) ([]Rule, error) {
	var out []Rule
	for _, h := range hosts {
		r, err := ParseRule(h)
		if err != nil {
			return nil, fmt.Errorf("provider %s: %w", name, err)
		}
		if !r.IsName() {
			return nil, fmt.Errorf("provider %s: %q is an address; a provider holds host names", name, h)
		}
		if why := hostRefusal(r); why != "" {
			return nil, fmt.Errorf("provider %s: %q is refused: %s", name, h, why)
		}
		out = append(out, r)
	}
	return out, nil
}

// publicSuffixes are multi-label public suffixes a wildcard must not stand for (a wildcard over them would cover
// every registrant). The list is data; extend it here.
var publicSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true, "com.au": true, "net.au": true, "org.au": true,
	"co.jp": true, "co.nz": true, "com.br": true, "co.in": true, "com.cn": true, "com.mx": true, "co.kr": true,
}

// hostRefusal returns why a provider host is refused, or "" when it may be shipped or added.
func hostRefusal(r Rule) string {
	if u := userContentOf(r.Name); u != "" {
		return "anyone can publish content under " + u
	}
	if !strings.Contains(r.Name, ".") {
		return "a host name needs a dot"
	}
	if r.Wild && publicSuffixes[r.Name] {
		return "a wildcard over a public suffix covers every registrant"
	}
	return ""
}

// userContentOf returns the user-content platform host (from the refusal list) that name is or sits under, or "".
// Unlike UserContentRefusal, exact names count: a provider never names a user's own site under such a platform.
func userContentOf(name string) string {
	for _, u := range userContent {
		if name == u || strings.HasSuffix(name, "."+u) {
			return u
		}
	}
	return ""
}

// Lookup returns the provider called name.
func (c *Catalog) Lookup(name string) (*Provider, bool) {
	p, ok := c.providers[name]
	return p, ok
}

// Names lists every provider name, sorted.
func (c *Catalog) Names() []string {
	out := make([]string, 0, len(c.providers))
	for n := range c.providers {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Resolve returns the providers called names, in the order given. An unknown name is an error that lists the known
// names; the caller adds the source of the name.
func (c *Catalog) Resolve(names []string) ([]*Provider, error) {
	var out []*Provider
	for _, n := range names {
		p, ok := c.providers[n]
		if !ok {
			return nil, fmt.Errorf("unknown provider %q; known providers: %s", n, strings.Join(c.Names(), ", "))
		}
		out = append(out, p)
	}
	return out, nil
}

// SafeSet lists the names of the curated safe providers, sorted.
func (c *Catalog) SafeSet() []string {
	var out []string
	for _, n := range c.Names() {
		if c.providers[n].Safe {
			out = append(out, n)
		}
	}
	return out
}

// Agents are the commands that isolait knows as agents.
func (c *Catalog) Agents() []string { return slices.Sorted(maps.Keys(c.tools)) }

// ShippedTools returns the shipped providers for a command basename, if the table has one.
func (c *Catalog) ShippedTools(command string) ([]string, bool) {
	names, ok := c.tools[command]
	return names, ok
}

// BaseURLHosts reads the forwarded variables named *_BASE_URL or *_API_BASE and returns the hosts their https URLs
// name, with a notice for each variable that adds nothing or adds something other than what its name suggests. vars
// must hold only the variables the user forwarded into the sandbox: nothing else is read.
func BaseURLHosts(vars map[string]string) (hosts, notices []string) {
	names := make([]string, 0, len(vars))
	for k := range vars {
		if strings.HasSuffix(k, "_BASE_URL") || strings.HasSuffix(k, "_API_BASE") {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, k := range names {
		v := vars[k]
		if !strings.HasPrefix(v, "https://") {
			notices = append(notices, fmt.Sprintf("egress: %s is not an https:// URL; no host is added from it", k))
			continue
		}
		u, err := url.Parse(v)
		if err != nil {
			notices = append(notices, fmt.Sprintf("egress: %s is not a valid URL (%v); no host is added from it", k, err))
			continue
		}
		if u.Port() != "" {
			notices = append(notices, fmt.Sprintf("egress: %s: port %s is ignored (ports are not enforced)", k, u.Port()))
		}
		host := strings.ToLower(u.Hostname())
		r, err := ParseRule(host)
		switch {
		case err != nil || !r.IsName():
			notices = append(notices, fmt.Sprintf("egress: %s names %q, which is not a host name; no host is added from it", k, host))
		case hostRefusal(r) != "":
			notices = append(notices, fmt.Sprintf("egress: %s names %s, refused: %s; no host is added from it", k, host, hostRefusal(r)))
		default:
			hosts = append(hosts, host)
			notices = append(notices, fmt.Sprintf("egress: %s adds host %s (forwarded variable)", k, host))
		}
	}
	return hosts, notices
}
