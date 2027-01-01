package config

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/netd"
)

// The treatments of a secret tool: who holds the secret, and whether the user is asked.
const (
	ToolAsk    = "ask"        // the tool's own sandbox holds the secret; the user is asked once in a session
	ToolAlways = "ask-always" // the same, for each command
	ToolNoAsk  = "no-ask"     // the same, without a question
	ToolDirect = "direct"     // the agent's sandbox gets the tool and the secret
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
	Deep      bool          // Refuse is not the shipped list: its words count wherever they stand
	Idle      time.Duration // locked again after this time without use; 0: never
	Max       time.Duration // and after this time at the latest; 0: when the session ends
	Answer    time.Duration // how long a command waits for the user

	// for docker only, and never from a definition: whose engine it uses (docker_sandbox), and how much one of its own
	// may store. Every other tool has "".
	Engine  string
	Storage uint64
}

// dockerTool is the tool that needs a container engine and no secret.
const dockerTool = "docker"

const defaultAnswerDelay = attach.AskGuard

// shippedTools are the tools that need no definition by the user.
var shippedTools = map[string]SecretToolLayer{
	"gh": {SecretEnv: map[string]string{"GH_TOKEN": "gh auth token"}, EgressProviders: []string{"github"}, EgressAllow: []string{"uploads.github.com"},
		Refuse: []string{"auth", "alias", "extension", "config"}},
	"kubectl": {Files: []string{"~/.kube/config"}, Refuse: []string{"config", "proxy", "--kubeconfig"}}, // its cluster is the user's to add
	dockerTool: {EgressProviders: []string{"docker-hub", "npm", "pypi", "crates", "go-proxy", "github"},
		EgressAllow: []string{"deb.debian.org", "security.debian.org", "archive.ubuntu.com", "security.ubuntu.com", "cdn.alpinelinux.org", "dl-cdn.alpinelinux.org",
			"release-assets.githubusercontent.com"}},
	"ssh": {SSHAgent: new(true), Files: []string{"~/.ssh/known_hosts"}, EgressAllow: []string{"github.com"}},
}

var toolRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

// ValidToolName says whether name can be the name of a secret tool.
func ValidToolName(name string) bool {
	return toolRe.MatchString(name) && name != "isolait" && name != "request"
}

// ParseTime reads how long something may last, such as "15m".
func ParseTime(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a time such as 15m or 1h30m", s)
	}
	return d, CheckTime(d)
}

// CheckTime says whether something may last that long.
func CheckTime(d time.Duration) error {
	if d < time.Second || d > 7*24*time.Hour {
		return errors.New("a time has to be between 1 second and 7 days (168h)")
	}
	return nil
}

func validTreatment(t string) bool {
	return slices.Contains([]string{ToolAsk, ToolAlways, ToolNoAsk, ToolDirect, ToolOff}, t)
}

// validateTools checks the keys about secret tools of one file.
func (l Layer) validateTools(src string) error {
	bad := func(key, why string) error { return fmt.Errorf("%s: key %q: %s", src, key, why) }
	delay := defaultAnswerDelay
	if l.AnswerDelay != nil {
		delay, _ = time.ParseDuration(*l.AnswerDelay)
	}
	times := func(key string, ts ...*string) error {
		for i, t := range ts {
			if t == nil {
				continue
			}
			if d, err := ParseTime(*t); err != nil {
				return bad(key+"."+[]string{"idle", "max", "answer"}[i], `must be a time such as "15m"`)
			} else if i == 2 && d <= delay {
				return bad(key+".answer", fmt.Sprintf("must be more than %s (answer_delay): a question takes no answer before that", delay))
			}
		}
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(l.SecretTool)) {
		t, key := l.SecretTool[name], "secret_tool."+name
		if !ValidToolName(name) {
			return bad(key, "is not a command name")
		}
		if name == dockerTool {
			for k, set := range map[string]bool{"files": len(t.Files) > 0, "secret_env": len(t.SecretEnv) > 0, "ssh_agent": t.SSHAgent != nil && *t.SSHAgent} {
				if set {
					return bad(key+"."+k, "docker takes no login: every container could read it")
				}
			}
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
			return bad("tool_access."+name, `must be "ask", "ask-always", "no-ask", "direct" or "off"`)
		}
		if name == dockerTool && t == ToolDirect {
			return bad("tool_access."+name, "docker cannot be direct: its engine does not run in the agent's sandbox")
		}
	}
	if r := l.ToolRules; r != nil {
		if r.Default != nil && (!validTreatment(*r.Default) || *r.Default == ToolOff) {
			return bad("tool_rules.default", `must be "ask", "ask-always", "no-ask" or "direct"`)
		}
		return times("tool_rules", r.Idle, r.Max, r.Answer)
	}
	return nil
}

// SecretTools returns the tools that exist, the treatment that each has in this session's config (none: off), and the
// treatment that a plain `allow tool` gives.
//
// A tool that cannot be used because of its own file, or because it has no definition any more, is left out; Load warned.
func (r Result) SecretTools() (tools map[string]SecretTool, access map[string]string, def string, err error) {
	tools, access, def, _, err = r.secretTools()
	return tools, access, def, err
}

func (r Result) secretTools() (tools map[string]SecretTool, access map[string]string, def string, warn []string, err error) {
	tools, access, def = map[string]SecretTool{}, map[string]string{}, ToolAsk
	set := func(d *time.Duration, s *string) {
		if s != nil {
			*d, _ = time.ParseDuration(*s) // validated with the file
		}
	}
	rules := SecretTool{Answer: time.Minute}
	layers := maps.Clone(shippedTools)
	bad := maps.Clone(r.toolBad)
	if bad == nil {
		bad = map[string]string{}
	}
	for name, u := range r.toolFiles {
		l := over(layers[name], u)
		if _, err := r.catalog.Resolve(l.EgressProviders); err != nil {
			warn = append(warn, fmt.Sprintf("the tool %s is left out: %s: %v", name, r.toolFile(name), err))
			bad[name] = err.Error()
			continue
		}
		layers[name] = l
	}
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
			layers[name] = over(layers[name], u)
		}
		for name, how := range t.layer.ToolAccess {
			access[name] = how
		}
	}
	for name := range bad { // not with other settings than its file has: they may allow more
		delete(layers, name)
	}
	for name, l := range layers {
		t := rules
		t.Name, t.SecretEnv, t.SSHAgent, t.Allow, t.Refuse = name, l.SecretEnv, l.SSHAgent != nil && *l.SSHAgent, l.EgressAllow, l.Refuse
		if name == dockerTool {
			t.Engine, t.Storage = r.Config.DockerSandbox, Bytes(r.Config.DockerStorage)
		}
		t.Deep = !slices.Equal(l.Refuse, shippedTools[name].Refuse)
		for _, f := range l.Files {
			t.Files = append(t.Files, strings.TrimPrefix(f, "~/"))
		}
		ps, err := r.catalog.Resolve(l.EgressProviders)
		if err != nil {
			return nil, nil, "", nil, fmt.Errorf("secret_tool.%s: %w", name, err)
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
			delete(access, name)
			if bad[name] != "" {
				continue
			}
			warn = append(warn, fmt.Sprintf("the settings allow the tool %s, but nothing defines it: there is no %s and no [secret_tool.%s] in the global config", name, r.toolFile(name), name))
		}
	}
	slices.Sort(warn)
	return tools, access, def, warn, nil
}

// over is l with the keys that u sets in place of its own.
func over(l, u SecretToolLayer) SecretToolLayer {
	if u.SecretEnv != nil {
		l.SecretEnv = u.SecretEnv
	}
	for _, f := range []struct{ to, from *[]string }{{&l.Files, &u.Files}, {&l.EgressProviders, &u.EgressProviders}, {&l.EgressAllow, &u.EgressAllow}, {&l.Refuse, &u.Refuse}} {
		if *f.from != nil {
			*f.to = *f.from
		}
	}
	for _, f := range []struct{ to, from **string }{{&l.Idle, &u.Idle}, {&l.Max, &u.Max}, {&l.Answer, &u.Answer}} {
		if *f.from != nil {
			*f.to = *f.from
		}
	}
	if u.SSHAgent != nil {
		l.SSHAgent = u.SSHAgent
	}
	return l
}

// ToolOff says whether the settings turn a tool off by name, also one that is not known.
func (r Result) ToolOff(name string) bool { return slices.Contains(r.ToolsOff(), name) }

// ToolsOff are the tools that the settings turn off.
func (r Result) ToolsOff() (off []string) {
	how := map[string]string{}
	for _, t := range r.tiers {
		maps.Copy(how, t.layer.ToolAccess)
	}
	for _, n := range slices.Sorted(maps.Keys(how)) {
		if how[n] == ToolOff {
			off = append(off, n)
		}
	}
	return off
}
