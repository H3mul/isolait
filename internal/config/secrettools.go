package config

import (
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/netd"
)

// The treatments of a secret tool: who holds the secret, and whether the user is asked.
const (
	ToolAsk    = "ask"    // the tool's own sandbox holds the secret; the user is asked first
	ToolNoAsk  = "no-ask" // the same, without a question
	ToolDirect = "direct" // the agent's sandbox gets the tool and the secret
	ToolOff    = "off"
)

// SecretToolLayer is one [secret_tool.NAME] table: a new tool, or changes to a shipped one. A key that is set replaces
// the shipped value.
type SecretToolLayer struct {
	SecretEnv       map[string]string `toml:"secret_env"`
	Files           []string          `toml:"files"`
	SSHAgent        *bool             `toml:"ssh_agent"`
	EgressProviders []string          `toml:"egress_providers"`
	EgressAllow     []string          `toml:"egress_allow"`
	Refuse          []string          `toml:"refuse"`
	Idle            *string           `toml:"idle"`
	Max             *string           `toml:"max"`
	Answer          *string           `toml:"answer"`
}

// ToolRulesLayer is the [tool_rules] table.
type ToolRulesLayer struct {
	Default *string `toml:"default"`
	Idle    *string `toml:"idle"`
	Max     *string `toml:"max"`
	Answer  *string `toml:"answer"`
}

// SecretTool is a tool that needs a secret, as defined by the shipped set and the global config.
type SecretTool struct {
	Name      string
	SecretEnv map[string]string // variable: the host command that prints its value
	Files     []string          // paths below the user's home that are copied, without the ~/
	SSHAgent  bool
	Hosts     []string // host names from egress_providers
	Allow     []string // egress_allow
	Refuse    []string
	Idle      time.Duration // locked again after this time without use
	Max       time.Duration // and after this time at the latest
	Answer    time.Duration // how long a command waits for the user
}

// shippedTools are the tools that need no definition by the user.
var shippedTools = map[string]SecretToolLayer{
	"gh": {SecretEnv: map[string]string{"GH_TOKEN": "gh auth token"}, EgressProviders: []string{"github"}, EgressAllow: []string{"uploads.github.com"},
		Refuse: []string{"auth", "alias", "extension", "config"}},
	"kubectl": {Files: []string{"~/.kube/config"}, Refuse: []string{"config", "proxy", "--kubeconfig"}}, // its cluster is the user's to add
	"ssh":     {SSHAgent: new(true), Files: []string{"~/.ssh/known_hosts"}, EgressAllow: []string{"github.com"}},
}

var toolRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

func validTreatment(t string) bool {
	return slices.Contains([]string{ToolAsk, ToolNoAsk, ToolDirect, ToolOff}, t)
}

// validateTools checks the keys about secret tools of one file.
func (l Layer) validateTools(src string) error {
	bad := func(key, why string) error { return fmt.Errorf("%s: key %q: %s", src, key, why) }
	times := func(key string, ts ...*string) error {
		for i, t := range ts {
			if t == nil {
				continue
			}
			if d, err := time.ParseDuration(*t); err != nil || d < time.Second || d > 7*24*time.Hour {
				return bad(key+"."+[]string{"idle", "max", "answer"}[i], `must be a time such as "15m"`)
			} else if i == 2 && d <= 5*time.Second {
				return bad(key+".answer", "must be more than 5s: a question takes no answer before that")
			}
		}
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(l.SecretTool)) {
		t, key := l.SecretTool[name], "secret_tool."+name
		if !toolRe.MatchString(name) || name == "isolait" || name == "request" {
			return bad(key, "is not a command name")
		}
		for v, c := range t.SecretEnv {
			if !envRe.MatchString(v) || len(strings.Fields(c)) == 0 {
				return bad(key+".secret_env", fmt.Sprintf("%q needs a variable name and a command that prints the secret", v))
			}
		}
		for _, f := range t.Files {
			rel, ok := strings.CutPrefix(f, "~/")
			if !ok || !filepath.IsLocal(rel) || filepath.Clean(rel) != rel {
				return bad(key+".files", fmt.Sprintf("%q must be a file below your home, such as \"~/.kube/config\"", f))
			}
		}
		for _, e := range t.EgressAllow {
			if _, err := netd.ParseRule(e); err != nil {
				return bad(key+".egress_allow", err.Error())
			}
		}
		for _, r := range t.Refuse {
			if r == "" || strings.ContainsAny(r, " \t\n=") {
				return bad(key+".refuse", fmt.Sprintf("%q must be one word or one option", r))
			}
		}
		if err := times(key, t.Idle, t.Max, t.Answer); err != nil {
			return err
		}
	}
	for name, t := range l.ToolAccess {
		if !validTreatment(t) {
			return bad("tool_access."+name, `must be "ask", "no-ask", "direct" or "off"`)
		}
	}
	if r := l.ToolRules; r != nil {
		if r.Default != nil && (!validTreatment(*r.Default) || *r.Default == ToolOff) {
			return bad("tool_rules.default", `must be "ask", "no-ask" or "direct"`)
		}
		return times("tool_rules", r.Idle, r.Max, r.Answer)
	}
	return nil
}

// SecretTools returns the tools that exist, the treatment that each has in this session's config (none: off), and the
// treatment that a plain `allow tool` gives.
func (r Result) SecretTools() (tools map[string]SecretTool, access map[string]string, def string, err error) {
	tools, access, def = map[string]SecretTool{}, map[string]string{}, ToolAsk
	set := func(d *time.Duration, s *string) {
		if s != nil {
			*d, _ = time.ParseDuration(*s) // validated with the file
		}
	}
	rules := SecretTool{Idle: 15 * time.Minute, Max: 8 * time.Hour, Answer: time.Minute}
	layers := maps.Clone(shippedTools)
	for _, t := range r.tiers {
		if tr := t.layer.ToolRules; tr != nil {
			set(&rules.Idle, tr.Idle)
			set(&rules.Max, tr.Max)
			set(&rules.Answer, tr.Answer)
			if tr.Default != nil {
				def = *tr.Default
			}
		}
		for name, u := range t.layer.SecretTool { // only the global config has any
			l := layers[name]
			if u.SecretEnv != nil {
				l.SecretEnv = u.SecretEnv
			}
			for _, f := range []struct{ to, from *[]string }{{&l.Files, &u.Files}, {&l.EgressProviders, &u.EgressProviders}, {&l.EgressAllow, &u.EgressAllow}, {&l.Refuse, &u.Refuse}} {
				if *f.from != nil {
					*f.to = *f.from
				}
			}
			if u.SSHAgent != nil {
				l.SSHAgent = u.SSHAgent
			}
			l.Idle, l.Max, l.Answer = u.Idle, u.Max, u.Answer
			layers[name] = l
		}
		for name, how := range t.layer.ToolAccess {
			access[name] = how
		}
	}
	for name, l := range layers {
		t := rules
		t.Name, t.SecretEnv, t.SSHAgent, t.Allow, t.Refuse = name, l.SecretEnv, l.SSHAgent != nil && *l.SSHAgent, l.EgressAllow, l.Refuse
		for _, f := range l.Files {
			t.Files = append(t.Files, strings.TrimPrefix(f, "~/"))
		}
		ps, err := r.catalog.Resolve(l.EgressProviders)
		if err != nil {
			return nil, nil, "", fmt.Errorf("secret_tool.%s: %w", name, err)
		}
		for _, p := range ps {
			for _, h := range p.Hosts {
				t.Hosts = append(t.Hosts, h.Text)
			}
		}
		set(&t.Idle, l.Idle)
		set(&t.Max, l.Max)
		set(&t.Answer, l.Answer)
		tools[name] = t
	}
	for name, how := range access {
		if _, ok := tools[name]; !ok {
			if how == ToolOff { // a repository may turn off a tool that is not known here
				delete(access, name)
				continue
			}
			return nil, nil, "", fmt.Errorf("tool_access: no secret tool is called %q; define [secret_tool.%s] in the global config", name, name)
		}
	}
	return tools, access, def, nil
}
