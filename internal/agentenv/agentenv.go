// Package agentenv describes a session's policy to the agent inside it: the files in /isolait/env, the answers of
// `isolait whoami`, and the text that tells an agent to ask. It says what is granted, never what exists on the host.
package agentenv

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/H3mul/isolait/internal/netd"
)

// Dir is where the files are in the sandbox.
const Dir = "/isolait/env"

const (
	schema    = 1
	maxDenied = 64
)

// Policy is policy.json. All paths are the sandbox's own.
type Policy struct {
	Schema     int             `json:"schema"`
	Generation int             `json:"generation"` // goes up with every change
	Updated    string          `json:"updated"`
	Session    string          `json:"session"`
	Profile    string          `json:"profile"`
	Leader     string          `json:"leader"`
	Mounts     []Mount         `json:"mounts"`
	Ports      []string        `json:"ports"`
	Tools      []Tool          `json:"tools,omitempty"`
	KnownTools []string        `json:"known_tools,omitempty"` // those with a definition, allowed here or not
	ToolsOff   []string        `json:"tools_off,omitempty"`   // those that the user or the project turned off
	Egress     Egress          `json:"egress"`
	Timed      []Timed         `json:"timed,omitempty"` // the grants that end by themselves
	Ended      []Timed         `json:"ended,omitempty"` // those that did
	Requests   bool            `json:"requests"`        // the agent may ask with isolait request
	Features   map[string]bool `json:"features"`
	Limits     Limits          `json:"limits"`
}

// Mount is one mounted directory; ReadOnly and Held are relative to it.
type Mount struct {
	Path     string   `json:"path"`
	Mode     string   `json:"mode"`
	ReadOnly []string `json:"read_only,omitempty"`
	Held     []string `json:"held,omitempty"`
}

// Tool is a tool that works with a secret of the user.
type Tool struct {
	Name  string `json:"name"`
	How   string `json:"how"`   // ask, no-ask or direct
	State string `json:"state"` // locked, waiting, unlocked or refused
}

// Egress is the network policy.
type Egress struct {
	Level   string   `json:"level"`
	Allowed []string `json:"allowed"`
	Denied  []string `json:"denied"`
	Edits   int      `json:"edits,omitempty"` // grows with each command and granted request that changes the level or denies something
}

// Limits are the session's caps; an empty or zero one is not set.
type Limits struct {
	Memory string `json:"memory,omitempty"`
	CPU    string `json:"cpu,omitempty"`
	Pids   int    `json:"pids,omitempty"`
}

// Denied is one entry of denied.json.
type Denied struct {
	Kind   string `json:"kind"` // host or address
	Target string `json:"target"`
	Count  int    `json:"count"`
	Last   string `json:"last"`
	Fix    string `json:"fix,omitempty"` // the command for the user, without the word isolait
}

var targetRe = regexp.MustCompile(`^[A-Za-z0-9._:*/-]{1,253}$`)

// Refused turns the engine's refusals, the most recent first, into the entries of denied.json. The names come from
// whatever ran in the sandbox: one that is not plainly a name is not repeated and gets no command.
func Refused(rs []netd.Refusal) []Denied {
	out := []Denied{}
	for _, r := range rs[:min(len(rs), maxDenied)] {
		d := Denied{Kind: "address", Target: r.What, Count: r.Count, Last: r.Last.UTC().Format("2006-01-02T15:04:05Z")}
		if r.Kind == "dns" {
			d.Kind = "host"
		}
		if !targetRe.MatchString(r.What) {
			d.Target = "(unprintable)"
		} else {
			d.Fix = strings.TrimPrefix(r.Suggest, "isolait ")
		}
		out = append(out, d)
	}
	return out
}

// Load reads policy.json from dir.
func Load(dir string) (Policy, error) {
	b, err := os.ReadFile(filepath.Join(dir, "policy.json"))
	if err != nil {
		return Policy{}, err
	}
	var p Policy
	if err := json.Unmarshal(b, &p); err != nil {
		return Policy{}, err
	}
	if p.Schema != schema {
		return Policy{}, fmt.Errorf("policy.json has schema %d, and this isolait knows %d", p.Schema, schema)
	}
	return p, nil
}

// New returns a policy with nothing in it.
func New() Policy {
	return Policy{Schema: schema, Mounts: []Mount{}, Ports: []string{}, Egress: Egress{Allowed: []string{}, Denied: []string{}}, Features: map[string]bool{}}
}

// Answer is what a check found.
type Answer struct {
	Granted bool   `json:"granted"`
	Target  string `json:"target"`
	Why     string `json:"why"`
	Fix     string `json:"fix,omitempty"`           // the command for the leader prompt; empty when none would help
	Request string `json:"request,omitempty"`       // the command for the agent, when it may ask the user itself
	Wider   string `json:"request_wider,omitempty"` // for a host: the one that opens the web
}

// Check says whether the policy grants a port, a host or a path. local says that this runs inside the session, where
// a path can be looked at. An error means that it cannot say.
func (p Policy) Check(kind, target string, local bool) (Answer, error) {
	a, err := p.check(kind, target, local)
	if err != nil {
		return a, err
	}
	why := a.Why
	a = p.limit(kind, a, time.Now())
	if !p.Requests {
		return a, nil
	}
	switch _, folder, held := strings.Cut(a.Fix, "allow write "); {
	case a.Granted && held: // a held folder, as a whole; the command is quoted already
		a.Request = "request write " + folder
	case kind == "path" && !a.Granted && why == notMounted && !within(a.Target, "/workspaces"):
		a.Request = "request mount " + Quote(a.Target)
	case kind == "path" && strings.HasPrefix(a.Fix, "mount --rw "):
		a.Request = "request " + a.Fix
	case kind == "port" && !a.Granted && a.Fix != "" && !strings.Contains(a.Target, "-"):
		a.Request = "request port " + a.Target
	case kind == "tool" && why != toolOff && strings.HasPrefix(a.Fix, "allow tool "):
		a.Request = "request tool " + strings.TrimPrefix(a.Fix, "allow tool ")
	case kind == "host" && !a.Granted && strings.HasPrefix(a.Fix, "allow egress host:"):
		a.Request, a.Wider = "request host "+strings.TrimPrefix(a.Fix, "allow egress host:"), "request egress internet"
	}
	return a, nil
}

func (p Policy) check(kind, target string, local bool) (Answer, error) {
	switch kind {
	case "port":
		return p.port(target)
	case "host":
		return p.host(target)
	case "path":
		return p.path(target, local)
	case "tool":
		return p.tool(target)
	}
	return Answer{}, fmt.Errorf("%q is not something to check: use port, host, path or tool", kind)
}

func (p Policy) port(target string) (Answer, error) {
	ports, err := netd.ParsePorts(target)
	if err != nil {
		return Answer{}, err
	}
	target = fmt.Sprint(ports[0]) // as a command for the user: nothing but the numbers
	if n := len(ports); n > 1 {
		target += fmt.Sprintf("-%d", ports[n-1])
	}
	for _, n := range ports {
		if !slices.Contains(p.Ports, fmt.Sprint(n)) {
			return Answer{Target: target, Why: fmt.Sprintf("port %d of the host is not open to this session", n), Fix: "allow port " + target}, nil
		}
	}
	return Answer{Granted: true, Target: target, Why: "open: connect to 127.0.0.1"}, nil
}

// HostOf is the host of a web address, or target itself when it is none.
func HostOf(target string) (string, error) {
	if !strings.Contains(target, "://") {
		return target, nil
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("that web address has no host")
	}
	return u.Hostname(), nil
}

func (p Policy) host(target string) (Answer, error) {
	target, err := HostOf(target)
	if err != nil {
		return Answer{}, err
	}
	a := Answer{Target: target}
	if ip, err := netip.ParseAddr(target); strings.TrimSuffix(strings.ToLower(target), ".") == "localhost" || err == nil && ip.IsLoopback() {
		a.Why = "that is the sandbox itself; a service on the user's machine is behind a port: isolait whoami check port N"
		return a, nil
	}
	why, fix, err := netd.Judge(p.Egress.Level, p.Egress.Allowed, p.Egress.Denied, target)
	if err != nil {
		return a, err
	}
	if why == "" {
		a.Granted, a.Why = true, "the network policy allows it"
		return a, nil
	}
	a.Why, a.Fix = why, strings.TrimPrefix(fix, "isolait ")
	return a, nil
}

func (p Policy) tool(target string) (Answer, error) {
	if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`).MatchString(target) {
		return Answer{}, errors.New("that is not the name of a tool")
	}
	for _, t := range p.Tools {
		if t.Name != target {
			continue
		}
		if strings.HasPrefix(t.State, "refused") {
			return Answer{Target: target, Why: t.State, Fix: "approve " + target}, nil
		}
		why := map[string]string{"ask": "run it as usual; the user is asked once in the session", "ask-always": "run it as usual; the user is asked for each command"}[t.How]
		return Answer{Granted: true, Target: target, Why: cmp.Or(why, "run it as usual; nobody is asked")}, nil
	}
	a := Answer{Target: target, Fix: "allow tool " + target}
	switch {
	case slices.Contains(p.ToolsOff, target):
		a.Why = toolOff
	case slices.Contains(p.KnownTools, target):
		a.Why = "isolait knows it, and it is not allowed in this session"
	default:
		a.Why = "isolait does not know it. It needs a definition, see " + Dir + "/REQUESTS.md"
		a.Fix += toolSettings
	}
	return a, nil
}

const (
	toolOff      = "the user turned it off; go on without it"
	toolSettings = " 'KEY = VALUE' ..."
)

const notMounted = "it is not in a mounted directory"

func (p Policy) path(target string, local bool) (Answer, error) {
	at := target
	if !filepath.IsAbs(at) {
		switch {
		case local:
			abs, err := filepath.Abs(at)
			if err != nil {
				return Answer{}, err
			}
			at = abs
		case len(p.Mounts) > 0: // the prompt means the directory the session started in, as `allow write` does
			at = filepath.Join(p.Mounts[0].Path, at)
		}
	}
	at = filepath.Clean(at)
	if local { // a link is judged by where it leads
		at = resolve(at, 100)
	}
	a := Answer{Target: at}
	for _, m := range p.Mounts {
		if !within(at, m.Path) {
			continue
		}
		for _, f := range m.ReadOnly {
			if within(at, m.Path+"/"+f) {
				a.Why, a.Fix = "it can be read, not written: your user's own tools run or obey this file", "allow write "+Quote(m.Path+"/"+f)
				return a, nil
			}
		}
		if m.Mode != "rw" {
			a.Why, a.Fix = "it can be read, not written: "+m.Path+" is mounted read-only", "mount --rw "+Quote(m.Path)
			if fi, err := os.Stat(m.Path); local && err == nil && !fi.IsDir() {
				a.Why, a.Fix = "it can be read, not written: a single file is always mounted read-only", ""
			}
			return a, nil
		}
		for _, f := range m.Held {
			if within(at, m.Path+"/"+f) {
				a.Granted, a.Why, a.Fix = true, "it can be written, but the changes stay in the sandbox until the user copies them out", "allow write "+Quote(m.Path+"/"+f)
				return a, nil
			}
		}
		if local && errors.Is(syscall.Access(at, 2), syscall.EROFS) {
			a.Why = "it can be read, not written: isolait keeps it closed"
			return a, nil
		}
		a.Granted, a.Why = true, "it can be read and written"
		return a, nil
	}
	if local {
		switch err := syscall.Access(at, 2); err {
		case nil:
			a.Granted, a.Why = true, "it can be read and written; it belongs to the sandbox, not to a project of the user"
			return a, nil
		case syscall.ENOENT, syscall.ENOTDIR:
		default:
			a.Why = "it can be read, not written: it is part of the sandbox's system, which no command opens"
			return a, nil
		}
	}
	a.Why, a.Fix = notMounted, "mount <the directory on the host>"
	return a, nil
}

// resolve follows the links on the way to p as a write would, also when what they lead to does not exist yet.
func resolve(p string, depth int) string {
	if r, err := filepath.EvalSymlinks(p); err == nil || depth == 0 || p == "/" {
		if err != nil {
			return p
		}
		return r
	}
	dir := resolve(filepath.Dir(p), depth-1)
	at := filepath.Join(dir, filepath.Base(p))
	link, err := os.Readlink(at)
	if err != nil {
		return at
	}
	if !filepath.IsAbs(link) {
		link = filepath.Join(dir, link)
	}
	return resolve(link, depth-1)
}

func within(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// Quote makes s one word of a command.
func Quote(s string) string {
	if regexp.MustCompile(`^[A-Za-z0-9._/@%+=:,-]+$`).MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
