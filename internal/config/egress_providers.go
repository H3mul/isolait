package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/profile"
)

// tier is one layer of the configuration as a session sees it: its label for the start line, the file it was read
// from (for errors) and what it set.
type tier struct {
	label string
	file  string
	layer Layer
}

// tiersOf lists the layers in precedence order, lowest first: global config, profile chain (parent first), trusted
// workspace config, the user's policy file for the directory, flags. Only the layers that exist are listed.
func tiersOf(global *Layer, gpath string, chain []ProfileFile, ws *Layer, wpath string, policy *Layer, policyFile string, saved *Saved, savedFile string, flags Layer, globalDir string) []tier {
	var ts []tier
	if global != nil {
		ts = append(ts, tier{"global config", gpath, *global})
	}
	for _, pf := range chain {
		ts = append(ts, tier{"profile " + pf.Name, profile.ProfileToml(globalDir, pf.Name), pf.Settings})
	}
	if ws != nil {
		ts = append(ts, tier{"workspace config", wpath, *ws})
	}
	if policy != nil {
		ts = append(ts, tier{"workspace policy", policyFile, *policy})
	}
	if saved != nil {
		ts = append(ts, tier{"saved", savedFile, saved.Layer})
	}
	return append(ts, tier{"command-line flags", flagsFile, flags})
}

// flagsFile is the file name the flags tier carries (it has no file).
const flagsFile = "command-line flags"

// catalogOf builds the provider table from the global config's definitions. Each error names the file.
func catalogOf(global *Layer, gpath string) (*netd.Catalog, error) {
	var defs []netd.ProviderDef
	if global != nil {
		names := make([]string, 0, len(global.EgressProvider))
		for n := range global.EgressProvider {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			pl := global.EgressProvider[n]
			d := netd.ProviderDef{Name: n, Hosts: pl.Hosts}
			if pl.Description != nil {
				d.Description = *pl.Description
			}
			defs = append(defs, d)
		}
	}
	cat, err := netd.NewCatalog(defs)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", gpath, err)
	}
	return cat, nil
}

// LoadCatalog returns the provider table the global config defines, with no session involved (isolait egress
// providers, and the names allow egress and deny egress resolve against). A missing global config is the shipped table.
func LoadCatalog(p Paths) (*netd.Catalog, error) {
	var global *Layer
	gpath := filepath.Join(p.GlobalDir, FileName)
	data, err := readRegular(gpath)
	switch {
	case err == nil:
		l, err := Parse(gpath, data)
		if err != nil {
			return nil, err
		}
		global = &l
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	return catalogOf(global, gpath)
}

// loadProviders builds the provider table from the global config's definitions and checks that every provider name
// any tier selects, or maps a command to, is known. Each error names the file and the key.
func (r *Result) loadProviders(global *Layer, gpath string) error {
	cat, err := catalogOf(global, gpath)
	if err != nil {
		return err
	}
	r.catalog = cat
	for _, t := range r.tiers {
		if _, err := cat.Resolve(t.layer.EgressProviders); err != nil {
			return fmt.Errorf("%s: key %q: %w", t.file, "egress_providers", err)
		}
		for _, cmd := range sortedCommands(t.layer.EgressToolProviders) {
			if _, err := cat.Resolve(t.layer.EgressToolProviders[cmd]); err != nil {
				return fmt.Errorf("%s: key %q, command %s: %w", t.file, "egress_tool_providers", cmd, err)
			}
		}
	}
	return nil
}

func sortedCommands(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// toolMapping returns the providers a command name maps to and the source of the mapping. The nearest layer that
// names the command wins (the policy file, then the profile chain child first, then the global config), then the shipped table. A command with
// no mapping returns false.
func (r Result) toolMapping(command string) ([]string, string, bool) {
	for i := len(r.tiers) - 1; i >= 0; i-- {
		t := r.tiers[i]
		if names, ok := t.layer.EgressToolProviders[command]; ok {
			return names, fmt.Sprintf("command %s, %s", command, t.label), true
		}
	}
	if names, ok := r.catalog.ShippedTools(command); ok {
		return names, "command " + command, true
	}
	return nil, "", false
}

// Egress composes the tool set of a session that runs command (its basename picks the tool mapping). It returns the
// effective policy with Providers and Names filled in, and the notices the start line prints. The providers are the
// union of the tiers' egress_providers, the command's mapping (always), and at level safe the curated safe set; their
// hosts, and the hosts of forwarded *_BASE_URL and *_API_BASE variables, are the names. forwarded looks up only the
// variables the user forwarded into the sandbox, so a variable the agent sets inside the sandbox is never read.
func (r Result) Egress(command string, forwarded func(string) (string, bool)) (EgressConfig, []string, error) {
	eg := r.Config.Egress
	eg.LevelFrom = "default"
	for _, t := range r.tiers {
		if t.layer.Egress != nil {
			eg.LevelFrom = t.label
		}
	}
	var uses []ProviderUse
	index := map[string]int{}
	add := func(name, from string) {
		if i, ok := index[name]; ok {
			for _, f := range uses[i].From {
				if f == from {
					return
				}
			}
			uses[i].From = append(uses[i].From, from)
			return
		}
		index[name] = len(uses)
		uses = append(uses, ProviderUse{Name: name, From: []string{from}})
	}
	for _, t := range r.tiers {
		from := t.label
		if t.file == flagsFile {
			from = "--egress-provider"
		}
		for _, n := range t.layer.EgressProviders {
			add(n, from)
		}
	}
	if names, from, ok := r.toolMapping(command); ok {
		for _, n := range names {
			add(n, from)
		}
	}
	if eg.Level == string(netd.LevelSafe) {
		for _, n := range r.catalog.SafeSet() {
			add(n, "level safe")
		}
	}
	chosen := make([]string, len(uses))
	for i, u := range uses {
		chosen[i] = u.Name
	}
	providers, err := r.catalog.Resolve(chosen)
	if err != nil {
		return EgressConfig{}, nil, err
	}
	var names []string
	seen := map[string]bool{}
	addName := func(h string) {
		if !seen[h] {
			seen[h] = true
			names = append(names, h)
		}
	}
	for _, p := range providers {
		for _, h := range p.Hosts {
			addName(h.Text)
		}
	}
	vars := map[string]string{}
	forward := r.Config.Env
	if r.Config.InheritEnv {
		forward = nil
		for _, e := range os.Environ() {
			n, _, _ := strings.Cut(e, "=")
			forward = append(forward, n)
		}
	}
	for _, n := range forward {
		if v, ok := forwarded(n); ok {
			vars[n] = v
		}
	}
	hosts, notices := netd.BaseURLHosts(vars)
	for _, h := range hosts {
		addName(h)
	}
	eg.Providers, eg.Names = uses, names
	return eg, notices, nil
}

// Learn turns a composed policy into learn mode: the level is whatever the flags set (internet), the recording is on,
// and the curated safe set is kept apart so the recording can say what the safe level would have refused.
func (r Result) Learn(eg EgressConfig, record string) EgressConfig {
	eg.Learn, eg.Record = true, record
	eg.SafeNames = nil
	for _, n := range r.catalog.SafeSet() {
		p, _ := r.catalog.Lookup(n)
		for _, h := range p.Hosts {
			eg.SafeNames = append(eg.SafeNames, h.Text)
		}
	}
	return eg
}
