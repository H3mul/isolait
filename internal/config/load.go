package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	ProfileSource string // where the selection came from: --profile, .isolait/config, global config or default

	tiers   []tier        // the layers, lowest precedence first (see Result.Egress)
	catalog *netd.Catalog // the provider table in force
}

// Sources of the profile selection, as printed at start.
const (
	SourceFlag      = "--profile"
	SourceWorkspace = WorkspaceDir + "/" + FileName
	SourceGlobal    = "global config"
	SourceDefault   = "default"
)

// Load resolves flags > trusted workspace config > global config > defaults for a session starting in
// workdir. Only workdir's own .isolait/config is ever read (never sub-directories or hot-added mounts).
func Load(p Paths, workdir string, flags Layer, tr *trust.Store) (Result, error) {
	var res Result
	var global, ws *Layer
	var chain []ProfileFile

	gpath := filepath.Join(p.GlobalDir, FileName)
	if data, err := readRegular(gpath); err == nil {
		l, err := Parse(gpath, data)
		if err != nil {
			return Result{}, err
		}
		global = &l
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
			res.Warnings = append(res.Warnings, fmt.Sprintf("workspace config %s ignored: not trusted (review it, then run `isolait trust`)", wpath))
			break
		}
		l, err := ParseWorkspace(wpath, data) // parsed from the same bytes that were hashed
		if err != nil {
			return Result{}, err
		}
		ws = &l
	}

	if err := selectProfile(&res, p, flags, global, ws); err != nil {
		return Result{}, err
	}
	chain, err = ProfileChain(p.GlobalDir, res.Profile)
	if err != nil {
		return Result{}, err
	}
	if err := flags.validateEgress("command-line flags"); err != nil {
		return Result{}, err
	}
	// precedence, lowest first: global config, profile chain (parent first), trusted workspace config, flags
	res.tiers = tiersOf(global, gpath, chain, ws, wpath, flags, p.GlobalDir)
	all := make([]Layer, len(res.tiers))
	for i, t := range res.tiers {
		all[i] = t.layer
	}
	if err := checkWildcards(all, global, chain, wpath, ws != nil, gpath, p.GlobalDir); err != nil {
		return Result{}, err
	}
	if err := res.loadProviders(global, gpath); err != nil {
		return Result{}, err
	}
	res.Config = Resolve(all...)
	return res, nil
}

// checkWildcards refuses user-content wildcard allow entries that egress_allow_wildcards_ok (global config only) does
// not name. Each refusal names the file that holds the entry: the global config, a profile.toml, the workspace config
// or the command line.
func checkWildcards(all []Layer, global *Layer, chain []ProfileFile, wpath string, hasWS bool, gpath, globalDir string) error {
	var ok []string
	if global != nil {
		ok = global.EgressAllowWildcardsOK
	}
	srcs := []string{}
	if global != nil {
		srcs = append(srcs, gpath)
	}
	for _, pf := range chain {
		srcs = append(srcs, profile.ProfileToml(globalDir, pf.Name))
	}
	if hasWS {
		srcs = append(srcs, wpath)
	}
	srcs = append(srcs, "command-line flags")
	if len(srcs) != len(all) {
		return fmt.Errorf("internal: %d config layers for %d sources", len(all), len(srcs))
	}
	for i, l := range all {
		for _, e := range l.EgressAllow {
			r, err := netd.ParseRule(e)
			if err != nil {
				return fmt.Errorf("%s: %w", srcs[i], err)
			}
			if err := netd.CheckAllowEntry(r, ok); err != nil {
				return fmt.Errorf("%s: %w", srcs[i], err)
			}
		}
	}
	return nil
}

// ParseWorkspace decodes a workspace config, which is held to more than a global one: it may not set a global-only
// key, and it may not widen to the level lan or open a private address, which only the user's own choices
// (flags, the global config or a profile) can do.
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
	switch {
	case len(l.EgressToolProviders) > 0:
		return Layer{}, fmt.Errorf("%s: key %q is accepted only in a profile or the global config: a workspace config cannot change what a command name means", src, "egress_tool_providers")
	case l.Egress != nil && *l.Egress == string(netd.LevelLan):
		return Layer{}, fmt.Errorf("%s: key %q: the level lan is accepted only from flags, the global config or a profile, never from a workspace config", src, "egress")
	}
	for _, e := range l.EgressAllow {
		if r, err := netd.ParseRule(e); err == nil && r.OverlapsPrivate() { // Parse has refused a malformed entry
			return Layer{}, fmt.Errorf("%s: key %q: %s covers private addresses, which a workspace config cannot open; put it in a profile or the global config, or start with --egress-allow", src, "egress_allow", e)
		}
	}
	return l, nil
}

// selectProfile sets res.Profile: --profile, else the trusted workspace config, else the global config, else
// default. Only a profile that already exists may be selected; the default profile is created by its first use.
func selectProfile(res *Result, p Paths, flags Layer, global, ws *Layer) error {
	name, source := profile.Default, SourceDefault
	switch {
	case flags.Profile != nil:
		name, source = *flags.Profile, SourceFlag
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
