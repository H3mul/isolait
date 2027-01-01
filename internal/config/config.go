// Package config loads isolait's tiered configuration: flags > trusted workspace .isolait/config >
// global config > defaults. A workspace config is ignored entirely until its exact content is trusted.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/term"
	toml "github.com/pelletier/go-toml/v2"
)

// Layer is one tier as written: scalars are pointers so "unset" differs from the zero value, which is
// what lets a higher tier override only what it sets. Flags are a Layer too.
type Layer struct {
	Profile     *string      `toml:"profile"`
	Leader      *string      `toml:"leader"`
	Tools       []string     `toml:"tools"`
	Env         []string     `toml:"env"`
	InheritEnv  *bool        `toml:"inherit_env"`
	InheritPath *bool        `toml:"inherit_path"`
	AllowUserns *bool        `toml:"allow_userns"`
	Limits      *LimitsLayer `toml:"limits"`
	// AllowSensitiveLink lists exact host paths a profile link may copy despite the credential rules (global only)
	AllowSensitiveLink []string `toml:"allow_sensitive_link"`
	Hints              *bool    `toml:"hints"` // global only: false silences the reminder to push

	// the workspace guard: more paths to make read-only (any file), paths to leave writable (global and policy file only)
	GuardFiles []string `toml:"guard_files"`
	GuardOpen  []string `toml:"guard_open"`

	// ports of the host and more directories that a session starts with (global and policy file only)
	Ports  []any   `toml:"ports"`
	Mounts []Mount `toml:"mounts"`

	// the copy of a project that a start makes: auto, on or off (global and policy file only), and up to how much git data
	// auto saves (global only)
	Snapshots          *string `toml:"snapshots"`
	SnapshotsAutoLimit *string `toml:"snapshots_auto_limit"`

	// whose Docker the agent's `docker` uses: per-session or off, and how much an engine of its own may store (global and
	// policy file only)
	DockerSandbox *string `toml:"docker_sandbox"`
	DockerStorage *string `toml:"docker_storage"`

	AnswerDelay *string `toml:"answer_delay"` // how long a question ignores keys and clicks (global only)

	AgentStatus   *bool `toml:"agent_status"`   // false: the agent does not set the window title (a workspace config can only say false)
	Clipboard     *bool `toml:"clipboard"`      // false: nothing in the sandbox sets the clipboard (a workspace config can only say false)
	AgentRequests *bool `toml:"agent_requests"` // false: the agent cannot ask the user (a workspace config can only say false)
	AgentNotes    *bool `toml:"agent_notes"`    // false: agents are not told about the sandbox (not in a workspace config)

	// egress policy: the level is a scalar (lan only from flags, the global config and a profile); the lists extend
	Egress                 *string  `toml:"egress"`
	EgressAllow            []string `toml:"egress_allow"`
	EgressDeny             []string `toml:"egress_deny"`
	EgressAllowWildcardsOK []string `toml:"egress_allow_wildcards_ok"` // global only

	// egress providers: names selected in any tier (lists extend); the command table and the definitions are
	// profile and global config only (the table) and global only (the definitions)
	EgressProviders     []string                 `toml:"egress_providers"`
	EgressToolProviders map[string][]string      `toml:"egress_tool_providers"`
	EgressProvider      map[string]ProviderLayer `toml:"egress_provider"`

	// tools that need a secret: definitions and rules are global only; a committed config may only turn one off
	SecretTool map[string]SecretToolLayer `toml:"secret_tool"`
	ToolRules  *ToolRulesLayer            `toml:"tool_rules"`
	ToolAccess map[string]string          `toml:"tool_access"`
}

// ProviderLayer is one [egress_provider.NAME] table: a user's provider definition, or an extension of a shipped set
// when NAME is shipped (global config only).
type ProviderLayer struct {
	Description *string  `toml:"description"`
	Hosts       []string `toml:"hosts"`
}

// LimitsLayer is the [limits] table as written.
type LimitsLayer struct {
	Pids     *int    `toml:"pids"`
	Memory   *string `toml:"memory"`
	CPU      *string `toml:"cpu"`
	Required *bool   `toml:"required"`
}

// Limits are per-session resource limits applied through a systemd user scope (best effort).
type Limits struct {
	Pids     int    // maximum processes and threads in the whole session
	Memory   string // systemd MemoryMax, e.g. "8G" or "50%"; empty means no cap
	CPU      string // systemd CPUQuota, e.g. "200%"; empty means no cap
	Required bool   // fail the start instead of warning when limits cannot be applied
}

// Config is the effective result.
type Config struct {
	Leader      string
	Tools       []string
	Env         []string
	InheritEnv  bool
	InheritPath bool
	AllowUserns bool
	Limits      Limits
	// AllowSensitiveLink are the exact paths profile links may copy despite the credential rules
	AllowSensitiveLink    []string
	Hints                 bool     // print the reminder to push when the declared part changed
	GuardFiles, GuardOpen []string // paths in a workspace to make read-only, and to leave writable
	Ports                 []int
	Mounts                []Mount
	Snapshots             string // auto, on or off
	AnswerDelay           time.Duration
	AgentStatus           bool   // the agent may set the title of the terminal
	Clipboard             bool   // programs in the sandbox may set the clipboard, never read it
	AgentRequests         bool   // the agent may ask the user for a port, a host name or a held folder
	AgentNotes            bool   // tell Claude Code and OpenCode how the sandbox answers
	SnapshotsAutoLimit    string // a size: auto saves only projects with less git data
	DockerSandbox         string // DockerPerSession or DockerOff
	DockerStorage         string // a size
	Egress                EgressConfig
}

// Values of docker_sandbox.
const (
	DockerPerSession = "per-session" // each session has an engine of its own, in gVisor
	DockerOff        = "off"         // the engine of the host: root on it for the agent
)

// RootWarning is what the user is told of DockerOff each time.
const RootWarning = "with docker the agent has root on this machine (docker_sandbox = \"off\"): a container can use any file, and no network rule holds"

// EgressConfig is the effective egress policy as written: the level's name and the entries, validated by netd when
// the session starts.
type EgressConfig struct {
	Level       string
	Allow       []string
	Deny        []string
	WildcardsOK []string      // egress_allow_wildcards_ok (global config only)
	Providers   []ProviderUse // the providers the session selected and why (set by Result.Egress)
	Names       []string      // the tool set's host names: the providers' hosts and introspected base URLs
	LevelFrom   string        // where the level came from: a layer's label, or "default"
	Learn       bool          // learn mode (a flag only): the engine records what the session asks for and connects to
	Record      string        // learn mode: the file the recording is written to at the session's end (0600), or ""
	SafeNames   []string      // learn mode: the safe set's host names, for the verdicts a safe level would give
}

// ProviderUse is a selected provider and the sources that selected it, as the start line and status print them.
type ProviderUse struct {
	Name string
	From []string
}

// Defaults returns the built-in configuration. Memory and CPU stay unset: a default cap would kill
// legitimate builds, so it is the user's decision.
func Defaults() Config {
	return Config{Leader: `ctrl-\`, Limits: Limits{Pids: 4096}, Hints: true, AnswerDelay: defaultAnswerDelay, AgentRequests: true, AgentStatus: true, Clipboard: true, AgentNotes: true, Snapshots: "auto", SnapshotsAutoLimit: "2G", DockerSandbox: DockerPerSession, DockerStorage: "20G", Egress: EgressConfig{Level: string(netd.DefaultLevel)}}
}

// Resolve applies layers in order (lowest precedence first) on top of the defaults: a set scalar replaces
// the earlier value, lists extend without duplicates.
func Resolve(layers ...Layer) Config {
	c := Defaults()
	for _, l := range layers {
		if l.Leader != nil {
			c.Leader = *l.Leader
		}
		if l.InheritEnv != nil {
			c.InheritEnv = *l.InheritEnv
		}
		if l.InheritPath != nil {
			c.InheritPath = *l.InheritPath
		}
		if l.AllowUserns != nil {
			c.AllowUserns = *l.AllowUserns
		}
		if l.Hints != nil {
			c.Hints = *l.Hints
		}
		if l.AnswerDelay != nil {
			c.AnswerDelay, _ = time.ParseDuration(*l.AnswerDelay) // validated with the file
		}
		if l.AgentStatus != nil {
			c.AgentStatus = *l.AgentStatus
		}
		if l.Clipboard != nil {
			c.Clipboard = *l.Clipboard
		}
		if l.AgentRequests != nil {
			c.AgentRequests = *l.AgentRequests
		}
		if l.AgentNotes != nil {
			c.AgentNotes = *l.AgentNotes
		}
		if l.Snapshots != nil {
			c.Snapshots = *l.Snapshots
		}
		if l.SnapshotsAutoLimit != nil {
			c.SnapshotsAutoLimit = *l.SnapshotsAutoLimit
		}
		if l.DockerSandbox != nil {
			c.DockerSandbox = *l.DockerSandbox
		}
		if l.DockerStorage != nil {
			c.DockerStorage = *l.DockerStorage
		}
		if l.Egress != nil {
			c.Egress.Level = *l.Egress
		}
		if lim := l.Limits; lim != nil {
			if lim.Pids != nil {
				c.Limits.Pids = *lim.Pids
			}
			if lim.Memory != nil {
				c.Limits.Memory = *lim.Memory
			}
			if lim.CPU != nil {
				c.Limits.CPU = *lim.CPU
			}
			if lim.Required != nil {
				c.Limits.Required = *lim.Required
			}
		}
		c.Tools = extend(c.Tools, l.Tools)
		c.Env = extend(c.Env, l.Env)
		c.AllowSensitiveLink = extend(c.AllowSensitiveLink, l.AllowSensitiveLink)
		c.GuardFiles = extend(c.GuardFiles, l.GuardFiles)
		c.GuardOpen = extend(c.GuardOpen, l.GuardOpen)
		ps, _ := PortNumbers(l.Ports) // validated with the file
		for _, p := range ps {
			if !slices.Contains(c.Ports, p) {
				c.Ports = append(c.Ports, p)
			}
		}
		for _, m := range l.Mounts {
			c.Mounts = append(slices.DeleteFunc(c.Mounts, func(o Mount) bool { return o.Path == m.Path }), m)
		}
		c.Egress.Allow = extend(c.Egress.Allow, l.EgressAllow)
		c.Egress.Deny = extend(c.Egress.Deny, l.EgressDeny)
		c.Egress.WildcardsOK = extend(c.Egress.WildcardsOK, l.EgressAllowWildcardsOK)
	}
	return c
}

func extend(base, add []string) []string {
	seen := make(map[string]bool, len(base))
	for _, s := range base {
		seen[s] = true
	}
	for _, s := range add {
		if !seen[s] {
			seen[s] = true
			base = append(base, s)
		}
	}
	return base
}

var (
	memoryRe = regexp.MustCompile(`^([1-9][0-9]*[KMGT]?|[1-9][0-9]?%|100%)$`)
	sizeRe   = regexp.MustCompile(`^[1-9][0-9]{0,6}[KMGT]?$`)
	cpuRe    = regexp.MustCompile(`^[1-9][0-9]{0,4}%$`)
	envRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// Bytes is a size as the config writes it, such as "2G".
func Bytes(size string) uint64 {
	digits := strings.TrimRight(size, "KMGT")
	n, _ := strconv.ParseUint(digits, 10, 64)
	return n << (10 * (strings.Index("KMGT", size[len(digits):]) + 1) * min(1, len(size)-len(digits)))
}

// Parse decodes and validates one config file. src is only used in error messages, which always name the
// file and the key.
func Parse(src string, data []byte) (Layer, error) {
	var l Layer
	if err := decode(src, data, &l); err != nil {
		return Layer{}, err
	}
	if err := l.validate(src); err != nil {
		return Layer{}, err
	}
	return l, nil
}

// decode reads a config file into v strictly: an unknown key, and one that only a profile.toml may hold, is an error.
func decode(src string, data []byte, v any) error {
	var top map[string]any
	if toml.Unmarshal(data, &top) == nil { // a malformed file is reported by the strict decode below
		for _, k := range []string{"link", "merge", "extends"} {
			if _, ok := top[k]; ok {
				return fmt.Errorf("%s: key %q: profiles are defined by the user in their profile.toml, never in %s", src, k, src)
			}
		}
	}
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	var miss *toml.StrictMissingError
	var de *toml.DecodeError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &miss):
		return fmt.Errorf("%s: unknown key %q", src, strings.Join(miss.Errors[0].Key(), "."))
	case errors.As(err, &de):
		row, _ := de.Position()
		if k := de.Key(); len(k) > 0 {
			return fmt.Errorf("%s: key %q (line %d): %s", src, strings.Join(k, "."), row, de.String())
		}
		return fmt.Errorf("%s: line %d: %s", src, row, de.String())
	}
	return fmt.Errorf("%s: %w", src, err)
}

func (l Layer) validate(src string) error {
	bad := func(key, why string) error { return fmt.Errorf("%s: key %q: %s", src, key, why) }
	if l.Profile != nil {
		if err := profile.ValidName(*l.Profile); err != nil {
			return bad("profile", err.Error())
		}
	}
	if l.Leader != nil {
		if _, err := term.ParseLeader(*l.Leader); err != nil {
			return bad("leader", err.Error())
		}
	}
	for _, cmd := range sortedCommands(l.EgressToolProviders) {
		if cmd == "" || strings.ContainsAny(cmd, "/ \t") {
			return bad("egress_tool_providers", fmt.Sprintf("%q is not a command name (a basename, without a path)", cmd))
		}
	}
	for _, t := range l.Tools {
		if !filepath.IsAbs(t) || filepath.Clean(t) != t {
			return bad("tools", fmt.Sprintf("%q must be a clean absolute path", t))
		}
	}
	for _, a := range l.AllowSensitiveLink {
		if !filepath.IsAbs(a) || filepath.Clean(a) != a {
			return bad("allow_sensitive_link", fmt.Sprintf("%q must be a clean absolute path", a))
		}
	}
	if s := l.AnswerDelay; s != nil {
		if d, err := time.ParseDuration(*s); err != nil || d < time.Second || d > 30*time.Second {
			return bad("answer_delay", `must be a time from "1s" to "30s"`)
		}
	}
	if s := l.Snapshots; s != nil && *s != "auto" && *s != "on" && *s != "off" {
		return bad("snapshots", `must be "auto", "on" or "off"`)
	}
	if s := l.DockerSandbox; s != nil && *s != DockerPerSession && *s != DockerOff {
		return bad("docker_sandbox", `must be "per-session" or "off" (the Docker of this machine, which is root on it)`)
	}
	if s := l.DockerStorage; s != nil && (!sizeRe.MatchString(*s) || Bytes(*s) < 1<<30) {
		return bad("docker_storage", `must be a size of at least "1G", such as "20G"`)
	}
	if s := l.SnapshotsAutoLimit; s != nil && !sizeRe.MatchString(*s) {
		return bad("snapshots_auto_limit", `must be a size such as "2G"`)
	}
	for key, list := range map[string][]string{"guard_files": l.GuardFiles, "guard_open": l.GuardOpen} {
		for _, g := range list {
			if !filepath.IsLocal(g) || filepath.Clean(g) == "." || strings.ContainsRune(g, 0) {
				return bad(key, fmt.Sprintf("%q must be a path inside the project, relative to its root", g))
			}
		}
	}
	if _, err := PortNumbers(l.Ports); err != nil {
		return bad("ports", err.Error())
	}
	for _, m := range l.Mounts {
		if !filepath.IsAbs(m.Path) || filepath.Clean(m.Path) != m.Path {
			return bad("mounts", fmt.Sprintf("path %q must be a clean absolute path", m.Path))
		}
	}
	for _, e := range l.Env {
		if !envRe.MatchString(e) {
			return bad("env", fmt.Sprintf("%q is not a valid variable name", e))
		}
	}
	if err := l.validateEgress(src); err != nil {
		return err
	}
	if err := l.validateTools(src); err != nil {
		return err
	}
	if lim := l.Limits; lim != nil {
		if lim.Pids != nil && (*lim.Pids < 16 || *lim.Pids > 4194304) {
			return bad("limits.pids", "must be between 16 and 4194304")
		}
		if lim.Memory != nil && !memoryRe.MatchString(*lim.Memory) {
			return bad("limits.memory", `must be a size such as "8G" or a percentage such as "50%"`)
		}
		if lim.CPU != nil && !cpuRe.MatchString(*lim.CPU) {
			return bad("limits.cpu", `must be a quota such as "200%"`)
		}
	}
	return nil
}

// validateEgress checks the egress keys of one layer: the level's name and every list entry's form. Whether a
// layer may use a level or a wildcard is decided by ParseWorkspace and by Load, which know the tier.
func (l Layer) validateEgress(src string) error {
	bad := func(key, why string) error { return fmt.Errorf("%s: key %q: %s", src, key, why) }
	if l.Egress != nil {
		if *l.Egress == "learn" {
			return bad("egress", "learn mode is flag-only (--egress learn); a configuration file cannot start a session in learn mode")
		}
		if _, err := netd.ParseLevel(*l.Egress); err != nil {
			return bad("egress", err.Error())
		}
	}
	for _, list := range []struct {
		key     string
		entries []string
	}{{"egress_allow", l.EgressAllow}, {"egress_deny", l.EgressDeny}, {"egress_allow_wildcards_ok", l.EgressAllowWildcardsOK}} {
		for _, e := range list.entries {
			if _, err := netd.ParseRule(e); err != nil {
				return bad(list.key, err.Error())
			}
		}
	}
	return nil
}
