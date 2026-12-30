package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/trust"
	toml "github.com/pelletier/go-toml/v2"
)

const (
	// WorkspaceDir is the per-workspace directory holding local config and state.
	WorkspaceDir = ".isolait"
	// FileName is the config file inside the global dir and inside WorkspaceDir.
	FileName      = "config"
	maxConfigSize = 64 << 10
)

// Paths are the global locations; tests pass temp dirs.
type Paths struct {
	GlobalDir string // $XDG_CONFIG_HOME/isolait
	StateDir  string // $XDG_STATE_HOME/isolait
}

// DefaultPaths resolves the XDG locations.
func DefaultPaths() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, err
	}
	dir := func(env, fallback string) string {
		if v := os.Getenv(env); filepath.IsAbs(v) {
			return filepath.Join(v, "isolait")
		}
		return filepath.Join(home, fallback, "isolait")
	}
	return Paths{GlobalDir: dir("XDG_CONFIG_HOME", ".config"), StateDir: dir("XDG_STATE_HOME", ".local/state")}, nil
}

// Result is the effective configuration plus anything the user should be told.
type Result struct {
	Config        Config
	Warnings      []string
	Profile       string // the profile the session uses
	ProfileSource string // where the selection came from: --profile, the policy file, .isolait/config, global config or default
	PolicyFile    string // the user's policy file for the directory, or "" when there is none
	Saved         *Saved // what the user changed in sessions with --save, or nil
	Untrusted     string // the workspace config that is there and is not trusted, or ""

	tiers   []tier        // the layers, lowest precedence first (see Result.Egress)
	catalog *netd.Catalog // the provider table in force

	globalDir   string
	answerDelay *string // as the global config has it

	toolFiles map[string]SecretToolLayer // the definitions in ToolsDir
	toolBad   map[string]string          // why a file there cannot be used: its tool is left out
}

// Sources of the profile selection, as printed at start.
const (
	SourceFlag      = "--profile"
	SourceWorkspace = WorkspaceDir + "/" + FileName
	SourceGlobal    = "global config"
	SourceDefault   = "default"
)

// Load resolves flags > saved changes > the user's workspace policy file > trusted workspace config > profile > global config > defaults for a session starting in
// workdir. Only workdir's own .isolait/config is ever read (never sub-directories or hot-added mounts).
func Load(p Paths, workdir string, flags Layer, tr *trust.Store) (Result, error) {
	s, err := ReadSaved(p.GlobalDir, workdir)
	if err != nil {
		return Result{}, err
	}
	return load(p, workdir, flags, tr, s)
}

func load(p Paths, workdir string, flags Layer, tr *trust.Store, saved *Saved) (Result, error) {
	var res Result
	var global, ws *Layer
	var chain []ProfileFile

	gpath := filepath.Join(p.GlobalDir, FileName)
	if data, err := readRegular(gpath); err == nil {
		l, err := Parse(gpath, data)
		if err != nil {
			return Result{}, err
		}
		global, res.answerDelay = &l, l.AnswerDelay
	} else if !errors.Is(err, os.ErrNotExist) {
		return Result{}, err
	}

	wpath, data, err := ReadWorkspace(workdir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		// no workspace config
	case err != nil:
		return Result{}, err
	default:
		ok, err := tr.IsTrusted(trust.Sum(data))
		if err != nil {
			return Result{}, err
		}
		if !ok {
			res.Untrusted = wpath
			res.Warnings = append(res.Warnings, fmt.Sprintf("workspace config %s ignored: not trusted (review it, then run `isolait trust`)", wpath))
			break
		}
		l, err := ParseWorkspace(wpath, data) // parsed from the same bytes that were hashed
		if err != nil {
			return Result{}, err
		}
		ws = &l
	}

	policy, policyFile, err := readPolicy(p.GlobalDir, workdir)
	if err != nil {
		return Result{}, err
	}
	res.PolicyFile, res.Saved = policyFile, saved
	savedFile, _, _ := SavedPath(p.GlobalDir, workdir)

	if err := selectProfile(&res, p, flags, global, ws, policy); err != nil {
		return Result{}, err
	}
	chain, err = ProfileChain(p.GlobalDir, res.Profile)
	if err != nil {
		return Result{}, err
	}
	if err := flags.validateEgress("command-line flags"); err != nil {
		return Result{}, err
	}
	// precedence, lowest first: global config, profile chain (parent first), trusted workspace config, the
	// user's policy file for this directory, flags
	res.tiers = tiersOf(global, gpath, chain, ws, wpath, policy, policyFile, saved, savedFile, flags, p.GlobalDir)
	all := make([]Layer, len(res.tiers))
	for i, t := range res.tiers {
		all[i] = t.layer
	}
	if err := checkWildcards(res.tiers, global); err != nil {
		return Result{}, err
	}
	if err := res.loadProviders(global, gpath); err != nil {
		return Result{}, err
	}
	res.Config = Resolve(all...)
	saved.takeAway(&res.Config)
	var warn, more []string
	res.globalDir = p.GlobalDir
	res.toolFiles, res.toolBad, warn = readToolFiles(p.GlobalDir, res.answerDelay)
	_, _, _, more, _ = res.secretTools() // an error is for those who need the tools
	res.Warnings = append(append(res.Warnings, warn...), more...)
	return res, nil
}

// takeAway removes what the user closed with --save.
func (saved *Saved) takeAway(c *Config) {
	if saved != nil {
		w := saved.Without
		ports, _ := PortNumbers(w.Ports) // checked with the file
		c.Ports = slices.DeleteFunc(c.Ports, func(p int) bool { return slices.Contains(ports, p) })
		c.Mounts = slices.DeleteFunc(c.Mounts, func(m Mount) bool { return slices.Contains(w.Mounts, m.Path) })
		c.GuardOpen = slices.DeleteFunc(c.GuardOpen, func(g string) bool { return slices.Contains(w.GuardOpen, g) })
	}
}

// checkWildcards refuses user-content wildcard allow entries that egress_allow_wildcards_ok (global config only) does
// not name. Each refusal names the file that holds the entry.
func checkWildcards(tiers []tier, global *Layer) error {
	var ok []string
	if global != nil {
		ok = global.EgressAllowWildcardsOK
	}
	for _, t := range tiers {
		for _, e := range t.layer.EgressAllow {
			r, err := netd.ParseRule(e)
			if err != nil {
				return fmt.Errorf("%s: %w", t.file, err)
			}
			if err := netd.CheckAllowEntry(r, ok); err != nil {
				return fmt.Errorf("%s: %w", t.file, err)
			}
		}
	}
	return nil
}

// ParseWorkspace decodes a workspace config, which is held to more than the user's own files: it may not set a
// key that weakens isolation or changes what a command means, widen to the level lan, or open a private address.
func ParseWorkspace(src string, data []byte) (Layer, error) {
	l, err := Parse(src, data)
	if err != nil {
		return Layer{}, err
	}
	var top map[string]any
	if err := toml.Unmarshal(data, &top); err != nil {
		return Layer{}, fmt.Errorf("%s: %w", src, err)
	}
	if err := refuseGlobalOnly(src, top); err != nil {
		return Layer{}, err
	}
	const instead = "put it in your own policy for this directory (`isolait workspace edit`)"
	if err := refuse(src, top, append([]string{"inherit_path", "egress_tool_providers", "agent_notes"}, userOnly...), "is not accepted in a workspace config; "+instead); err != nil {
		return Layer{}, err
	}
	if l.Egress != nil && *l.Egress == string(netd.LevelLan) {
		return Layer{}, fmt.Errorf("%s: key %q: the level lan is not accepted in a workspace config; %s, a profile or the global config, or start with --egress lan", src, "egress", instead)
	}
	if l.AgentRequests != nil && *l.AgentRequests {
		return Layer{}, fmt.Errorf("%s: key %q: a workspace config can only turn requests off (false); %s", src, "agent_requests", instead)
	}
	if l.AgentStatus != nil && *l.AgentStatus {
		return Layer{}, fmt.Errorf("%s: key %q: a workspace config can only turn it off (false); %s", src, "agent_status", instead)
	}
	if l.Clipboard != nil && *l.Clipboard {
		return Layer{}, fmt.Errorf("%s: key %q: a workspace config can only turn it off (false); %s", src, "clipboard", instead)
	}
	for name, how := range l.ToolAccess {
		if how != ToolOff {
			return Layer{}, fmt.Errorf("%s: key %q: a workspace config can only turn a tool \"off\"; %s", src, "tool_access."+name, instead)
		}
	}
	for _, e := range l.EgressAllow {
		if r, err := netd.ParseRule(e); err == nil && r.OverlapsPrivate() { // Parse has refused a malformed entry
			return Layer{}, fmt.Errorf("%s: key %q: %s covers private addresses, which a workspace config cannot open; %s, a profile or the global config, or start with --egress-allow", src, "egress_allow", e, instead)
		}
	}
	return l, nil
}

// selectProfile sets res.Profile: --profile, else the policy file, else the trusted workspace config, else the global config, else
// default. Only a profile that already exists may be selected; the default profile is created by its first use.
func selectProfile(res *Result, p Paths, flags Layer, global, ws, policy *Layer) error {
	name, source := profile.Default, SourceDefault
	switch {
	case flags.Profile != nil:
		name, source = *flags.Profile, SourceFlag
	case policy != nil && policy.Profile != nil:
		name, source = *policy.Profile, "workspace policy "+res.PolicyFile
	case ws != nil && ws.Profile != nil:
		name, source = *ws.Profile, SourceWorkspace
	case global != nil && global.Profile != nil:
		name, source = *global.Profile, SourceGlobal
	}
	if err := profile.ValidName(name); err != nil {
		return fmt.Errorf("profile selected by %s: %w", source, err)
	}
	if name != profile.Default && !profile.Exists(p.GlobalDir, name) {
		return fmt.Errorf("profile %q selected by %s does not exist; create it with `isolait profile create %s`", name, source, name)
	}
	res.Profile, res.ProfileSource = name, source
	return nil
}

// ReadWorkspace returns the workspace config path and content. It refuses symlinks (a hostile repository
// must not point the config at another file) and returns os.ErrNotExist when there is none.
func ReadWorkspace(workdir string) (path string, data []byte, err error) {
	dir := filepath.Join(workdir, WorkspaceDir)
	path = filepath.Join(dir, FileName)
	if fi, err := os.Lstat(dir); err != nil {
		return path, nil, err
	} else if !fi.IsDir() {
		return path, nil, fmt.Errorf("%s must be a real directory, not a symlink or file", dir)
	}
	data, err = readRegular(path)
	return path, data, err
}

// readRegular reads a regular file without following a final symlink, with a size cap.
func readRegular(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s is a symlink; refusing to follow it", path)
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxConfigSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxConfigSize)
	}
	return b, nil
}
