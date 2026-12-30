package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/H3mul/isolait/internal/profile"
	toml "github.com/pelletier/go-toml/v2"
)

// globalOnly are the keys only the user's global config may carry: they describe the host or the user, not a project.
var globalOnly = []string{"secret_tool", "tool_rules", "answer_delay", "leader", "allow_sensitive_link", "hints", "egress_allow_wildcards_ok", "egress_provider", "snapshots_auto_limit"}

// userOnly are the keys that weaken isolation for one project, or decide about the user's way back: the global config and the user's policy file for that
// project may set them, a profile and a committed config never.
var userOnly = []string{"allow_userns", "inherit_env", "guard_open", "snapshots", "ports", "mounts", "docker_sandbox", "docker_storage"}

// refuseGlobalOnly fails when top, a decoded file, sets a global-only key.
func refuseGlobalOnly(src string, top map[string]any) error {
	return refuse(src, top, globalOnly, "is accepted only in the global config")
}

func refuse(src string, top map[string]any, keys []string, why string) error {
	for _, k := range keys {
		if _, ok := top[k]; ok {
			return fmt.Errorf("%s: key %q %s", src, k, why)
		}
	}
	return nil
}

type profileToml struct {
	Extends     *string      `toml:"extends"`
	Env         []string     `toml:"env"`
	Tools       []string     `toml:"tools"`
	InheritPath *bool        `toml:"inherit_path"`
	Limits      *LimitsLayer `toml:"limits"`
	Link        []linkToml   `toml:"link"`
	Merge       []mergeToml  `toml:"merge"`
	Egress      *string      `toml:"egress"`
	EgressAllow []string     `toml:"egress_allow"`
	EgressDeny  []string     `toml:"egress_deny"`
	GuardFiles  []string     `toml:"guard_files"`
	AgentNotes  *bool        `toml:"agent_notes"`

	AgentRequests *bool `toml:"agent_requests"`
	AgentStatus   *bool `toml:"agent_status"`
	Clipboard     *bool `toml:"clipboard"`

	EgressProviders     []string            `toml:"egress_providers"`
	EgressToolProviders map[string][]string `toml:"egress_tool_providers"`
}

type linkToml struct {
	Src string `toml:"src"`
	Dst string `toml:"dst"`
}

type mergeToml struct {
	Path string   `toml:"path"`
	Keys []string `toml:"keys"`
}

// ProfileFile is one profile in a chain: its settings (the keys a profile may set, as a Layer) and what its
// declared tree adds (links and merges). Name is empty for a profile with no profile.toml.
type ProfileFile struct {
	Name     string
	Extends  string
	Settings Layer
	Source   profile.Source
}

// ParseProfile decodes and validates a profile.toml. src is used in error messages, which name the file and key.
func ParseProfile(src string, data []byte) (ProfileFile, error) {
	var top map[string]any
	toml.Unmarshal(data, &top) // a malformed file is reported by the strict decode below
	if err := refuseGlobalOnly(src, top); err != nil {
		return ProfileFile{}, err
	}
	if err := refuse(src, top, userOnly, "is accepted only in the global config or a workspace policy file (`isolait workspace edit`)"); err != nil {
		return ProfileFile{}, err
	}
	if _, ok := top["profile"]; ok {
		return ProfileFile{}, fmt.Errorf("%s: key %q: a profile cannot select a profile", src, "profile")
	}
	var t profileToml
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		var miss *toml.StrictMissingError
		if errors.As(err, &miss) {
			return ProfileFile{}, fmt.Errorf("%s: unknown key %q", src, strings.Join(miss.Errors[0].Key(), "."))
		}
		return ProfileFile{}, fmt.Errorf("%s: %w", src, err)
	}
	bad := func(key, why string) error { return fmt.Errorf("%s: key %q: %s", src, key, why) }
	pf := ProfileFile{Settings: Layer{Env: t.Env, Tools: t.Tools, InheritPath: t.InheritPath, Limits: t.Limits,
		Egress: t.Egress, EgressAllow: t.EgressAllow, EgressDeny: t.EgressDeny, GuardFiles: t.GuardFiles, AgentNotes: t.AgentNotes, AgentRequests: t.AgentRequests, AgentStatus: t.AgentStatus, Clipboard: t.Clipboard,
		EgressProviders: t.EgressProviders, EgressToolProviders: t.EgressToolProviders}}
	if err := pf.Settings.validate(src); err != nil {
		return ProfileFile{}, err
	}
	if t.Extends != nil {
		if err := profile.ValidName(*t.Extends); err != nil {
			return ProfileFile{}, bad("extends", err.Error())
		}
		pf.Extends = *t.Extends
	}
	for i, l := range t.Link {
		link, err := parseLink(l)
		if err != nil {
			return ProfileFile{}, bad(fmt.Sprintf("link[%d]", i), err.Error())
		}
		pf.Source.Links = append(pf.Source.Links, link)
	}
	for i, m := range t.Merge {
		rel, err := profile.CleanRel(m.Path)
		if err != nil {
			return ProfileFile{}, bad(fmt.Sprintf("merge[%d].path", i), err.Error())
		}
		if len(m.Keys) == 0 {
			return ProfileFile{}, bad(fmt.Sprintf("merge[%d].keys", i), "must list at least one top-level key")
		}
		pf.Source.Merges = append(pf.Source.Merges, profile.Merge{Path: rel, Keys: m.Keys})
	}
	return pf, nil
}

// parseLink checks a [[link]] entry: src is an absolute host path after ~ expansion, dst a relative path in the home.
func parseLink(l linkToml) (profile.Link, error) {
	src := l.Src
	if strings.HasPrefix(src, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return profile.Link{}, err
		}
		src = filepath.Join(home, src[2:])
	}
	if !filepath.IsAbs(src) {
		return profile.Link{}, fmt.Errorf("src %q must be an absolute path or start with ~/", l.Src)
	}
	dst, err := profile.CleanRel(l.Dst)
	if err != nil {
		return profile.Link{}, err
	}
	return profile.Link{Src: filepath.Clean(src), Dst: dst}, nil
}

// ProfileChain returns the profile and the profiles it extends, lowest (the root parent) first. A missing
// profile.toml is an empty profile. A cycle or a missing parent is an error.
func ProfileChain(globalDir, name string) ([]ProfileFile, error) {
	var chain []ProfileFile
	seen := map[string]bool{}
	for cur := name; ; {
		if seen[cur] {
			return nil, fmt.Errorf("profile %q: extends cycle through %q", name, cur)
		}
		seen[cur] = true
		pf, err := readProfile(globalDir, cur)
		if err != nil {
			return nil, err
		}
		pf.Name = cur
		pf.Source.Dir = profile.DeclaredDir(globalDir, cur)
		chain = append([]ProfileFile{pf}, chain...)
		if pf.Extends == "" {
			return chain, nil
		}
		if !profile.Exists(globalDir, pf.Extends) {
			return nil, fmt.Errorf("profile %q extends %q, which does not exist (create it with `isolait profile create %s`)", cur, pf.Extends, pf.Extends)
		}
		cur = pf.Extends
	}
}

func readProfile(globalDir, name string) (ProfileFile, error) {
	path := profile.ProfileToml(globalDir, name)
	data, err := readRegular(path)
	if errors.Is(err, os.ErrNotExist) {
		if name != profile.Default || profile.Exists(globalDir, name) {
			return ProfileFile{}, nil
		}
		// the default profile before its first use starts with the seed it will be created with
		return ParseProfile(path, profile.SeedText())
	}
	if err != nil {
		return ProfileFile{}, err
	}
	return ParseProfile(path, data)
}
