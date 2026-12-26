package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/profile"
)

// hosts of a session's tool set, as one string for substring checks
func names(eg EgressConfig) string { return "," + strings.Join(eg.Names, ",") + "," }

func sources(eg EgressConfig, name string) string {
	for _, p := range eg.Providers {
		if p.Name == name {
			return strings.Join(p.From, "; ")
		}
	}
	return ""
}

// lookupOf returns an environment lookup over the given values.
func lookupOf(vals map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := vals[k]; return v, ok }
}

func egressFor(t *testing.T, f fixture, flags Layer, command string) EgressConfig {
	t.Helper()
	res, err := f.load(t, flags)
	if err != nil {
		t.Fatal(err)
	}
	eg, _, err := res.Egress(command, lookupOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	return eg
}

// A new profile's providers reach the session for any command, and an undeclared default profile starts with the
// same seed, so an ephemeral first use gets the shipped defaults too.
func TestSeededProvidersAndCommandMapping(t *testing.T) {
	f := newFixture(t, "", "")
	must(t, os.MkdirAll(profile.DeclaredHome(f.paths.GlobalDir, profile.Default), 0o755))
	must(t, os.WriteFile(profile.ProfileToml(f.paths.GlobalDir, profile.Default), profile.SeedText(), 0o644))

	bash := egressFor(t, f, Layer{}, "bash")
	if !strings.Contains(names(bash), ",api.anthropic.com,") || !strings.Contains(names(bash), ",openrouter.ai,") {
		t.Errorf("bash does not reach the seeded providers: %v", bash.Names)
	}
	if strings.Contains(names(bash), "api.openai.com") {
		t.Errorf("bash reaches openai without selecting it: %v", bash.Names)
	}
	if got := sources(bash, "anthropic"); got != "profile default" {
		t.Errorf("anthropic source = %q", got)
	}
	claude := egressFor(t, f, Layer{}, "claude")
	if got := sources(claude, "anthropic"); got != "profile default; command claude" {
		t.Errorf("claude adds its mapping to the seed, source %q", got)
	}

	// an undeclared default profile starts with the seed: the same selection as the declared one
	g := newFixture(t, "", "")
	if got := sources(egressFor(t, g, Layer{}, "bash"), "openrouter"); got != "profile default" {
		t.Errorf("undeclared default: openrouter source %q", got)
	}

	// a declared profile that empties its list gets only the command's mapping
	writeProfile(t, f.paths.GlobalDir, profile.Default, "egress_providers = []\n")
	empty := egressFor(t, f, Layer{}, "bash")
	if len(empty.Names) != 0 || len(empty.Providers) != 0 {
		t.Errorf("an empty list selects nothing for bash: %v", empty.Names)
	}
	if got := egressFor(t, f, Layer{}, "claude"); sources(got, "anthropic") != "command claude" {
		t.Errorf("claude with an empty list: %+v", got.Providers)
	}
}

// The mapping is resolved per command name: the nearest layer that names it wins, a user entry replaces the shipped
// entry for that name, and an empty list turns the mapping off.
func TestToolMappingPrecedence(t *testing.T) {
	f := newFixture(t, "egress_tool_providers = { claude = [\"github\"] }\n", "")
	writeProfile(t, f.paths.GlobalDir, "work", "egress_tool_providers = { aider = [\"openrouter\"] }\n")
	makeProfile(t, f, "work")
	global := newFixture(t, "egress_tool_providers = { aider = [\"npm\"], codex = [] }\n", "")

	// profile over global over shipped
	eg := egressFor(t, f, Layer{Profile: ptr("work")}, "aider")
	if sources(eg, "openrouter") != "command aider, profile work" || sources(eg, "npm") != "" {
		t.Errorf("aider in profile work: %+v", eg.Providers)
	}
	gl := egressFor(t, global, Layer{}, "aider")
	if sources(gl, "npm") != "command aider, global config" {
		t.Errorf("aider from the global table: %+v", gl.Providers)
	}
	// the global table replaces the shipped entry for claude: anthropic is not added, github is
	cl := egressFor(t, f, Layer{}, "claude")
	if sources(cl, "github") != "command claude, global config" || sources(cl, "anthropic") != "profile default" {
		t.Errorf("claude with a global replacement: %+v", cl.Providers)
	}
	// an empty list turns the mapping off
	// (the undeclared default profile still contributes its seed; only the command's mapping is off)
	if cx := egressFor(t, global, Layer{}, "codex"); strings.Contains(fmt.Sprint(cx.Providers), "command codex") {
		t.Errorf("codex with an empty mapping: %+v", cx.Providers)
	}
	// a shipped mapping with nothing overriding it
	if sh := egressFor(t, f, Layer{}, "gemini"); sources(sh, "google-ai") != "command gemini" {
		t.Errorf("gemini shipped mapping: %+v", sh.Providers)
	}
}

// A profile that extends another inherits its mapping; the child's entry for the name wins.
func TestToolMappingFollowsTheExtendsChain(t *testing.T) {
	f := newFixture(t, "", "")
	writeProfile(t, f.paths.GlobalDir, "base", "egress_tool_providers = { aider = [\"npm\"] }\n")
	writeProfile(t, f.paths.GlobalDir, "child", "extends = \"base\"\n")
	makeProfile(t, f, "base")
	makeProfile(t, f, "child")
	if got := sources(egressFor(t, f, Layer{Profile: ptr("child")}, "aider"), "npm"); got != "command aider, profile base" {
		t.Errorf("inherited mapping: %q", got)
	}
	writeProfile(t, f.paths.GlobalDir, "child", "extends = \"base\"\negress_tool_providers = { aider = [\"pypi\"] }\n")
	eg := egressFor(t, f, Layer{Profile: ptr("child")}, "aider")
	if sources(eg, "pypi") != "command aider, profile child" || sources(eg, "npm") != "" {
		t.Errorf("the child's mapping does not win: %+v", eg.Providers)
	}
}

// Tiers: a workspace config may select providers by name, and may not define them or change a command's mapping.
// A profile may select and map, and may not define.
func TestProviderKeysByTier(t *testing.T) {
	f := newFixture(t, "", "")
	trustWorkspace(t, f, "egress_providers = [\"npm\"]\n")
	f.writeWorkspace(t, "egress_providers = [\"npm\"]\n")
	res, err := f.load(t, Layer{})
	if err != nil {
		t.Fatal(err)
	}
	if eg, _, _ := res.Egress("bash", lookupOf(nil)); sources(eg, "npm") != "workspace config" {
		t.Errorf("workspace selection: %+v", eg.Providers)
	}

	bad := []struct{ body, key string }{
		{"[egress_provider.corp]\ndescription = \"x\"\nhosts = [\"llm.corp.example\"]\n", "egress_provider"},
		{"egress_tool_providers = { aider = [\"npm\"] }\n", "egress_tool_providers"},
	}
	for _, tc := range bad {
		g := newFixture(t, "", "")
		trustWorkspace(t, g, tc.body)
		g.writeWorkspace(t, tc.body)
		if _, err := g.load(t, Layer{}); err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Errorf("workspace %q: %v, want an error naming %s", tc.body, err, tc.key)
		}
	}
	// a profile may not define providers; it names the key and says definitions are global-only
	p := newFixture(t, "", "")
	writeProfile(t, p.paths.GlobalDir, "work", "[egress_provider.corp]\ndescription = \"x\"\nhosts = [\"llm.corp.example\"]\n")
	makeProfile(t, p, "work")
	if _, err := p.load(t, Layer{Profile: ptr("work")}); err == nil || !strings.Contains(err.Error(), "egress_provider") || !strings.Contains(err.Error(), "global config") {
		t.Errorf("profile defines a provider: %v", err)
	}
}

// Definitions and extensions are global-only and show in the tool set: a profile selects the user's provider by name.
func TestGlobalDefinitionAndExtension(t *testing.T) {
	global := "[egress_provider.corp]\ndescription = \"company gateway\"\nhosts = [\"llm.corp.example\"]\n" +
		"[egress_provider.anthropic]\nhosts = [\"proxy.corp.example\"]\n"
	f := newFixture(t, global, "")
	writeProfile(t, f.paths.GlobalDir, "work", "egress_providers = [\"corp\"]\n")
	makeProfile(t, f, "work")
	eg := egressFor(t, f, Layer{Profile: ptr("work")}, "claude")
	if !strings.Contains(names(eg), ",llm.corp.example,") || !strings.Contains(names(eg), ",proxy.corp.example,") {
		t.Errorf("tool set lacks the user's hosts: %v", eg.Names)
	}
	if sources(eg, "corp") != "profile work" {
		t.Errorf("corp source: %+v", eg.Providers)
	}
}

// Unknown names fail with the source and the known names, for every tier.
func TestUnknownProviderNamesTheSourceAndKnownNames(t *testing.T) {
	f := newFixture(t, "", "")
	writeProfile(t, f.paths.GlobalDir, "work", "egress_providers = [\"nope\"]\n")
	makeProfile(t, f, "work")
	_, err := f.load(t, Layer{Profile: ptr("work")})
	if err == nil || !strings.Contains(err.Error(), "nope") || !strings.Contains(err.Error(), "known providers: ") ||
		!strings.Contains(err.Error(), filepath.Join("profiles", "work", "profile.toml")) {
		t.Errorf("unknown name in a profile: %v", err)
	}
	if _, err := newFixture(t, "", "").load(t, Layer{EgressProviders: []string{"nope"}}); err == nil || !strings.Contains(err.Error(), "command-line flags") {
		t.Errorf("unknown name from the flag: %v", err)
	}
}

// The safe level adds the curated safe set to the tool set; the tool level does not.
func TestSafeLevelAddsTheSafeSet(t *testing.T) {
	g := newFixture(t, "egress = \"safe\"\n", "")
	safe := egressFor(t, g, Layer{}, "bash")
	if !strings.Contains(names(safe), ",pypi.org,") || sources(safe, "pypi") != "level safe" {
		t.Errorf("safe level lacks the safe set: %+v", safe.Providers)
	}
	tool := egressFor(t, newFixture(t, "", ""), Layer{}, "bash")
	if strings.Contains(names(tool), "pypi.org") {
		t.Errorf("tool level has the safe set: %v", tool.Names)
	}
}

// Introspected base URLs come only from variables the user forwarded: an unforwarded variable with the same name
// pattern is not read, and the notice names the variable and the host.
func TestVariablesNotForwardedAreNotRead(t *testing.T) {
	f := newFixture(t, "", "")
	res, err := f.load(t, Layer{Env: []string{"ANTHROPIC_BASE_URL"}})
	if err != nil {
		t.Fatal(err)
	}
	eg, notices, err := res.Egress("bash", lookupOf(map[string]string{
		"ANTHROPIC_BASE_URL": "https://llm.corp.example/v1",
		"OPENAI_BASE_URL":    "https://openai.inside.example/", // set in the host but not forwarded
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(names(eg), ",llm.corp.example,") || strings.Contains(names(eg), "openai.inside.example") {
		t.Errorf("names = %v", eg.Names)
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "ANTHROPIC_BASE_URL adds host llm.corp.example") {
		t.Errorf("notices = %v", notices)
	}
}

// Learn mode is a flag only: no configuration file can start a session in it, and the error says so.
// 5.3: with inherit_env every variable reaches the sandbox, so the base URLs among them are read too.
func TestInheritedBaseURLsAreRead(t *testing.T) {
	t.Setenv("CORP_BASE_URL", "https://llm.corp.example/v1")
	f := newFixture(t, "", "")
	for _, on := range []bool{true, false} {
		res, err := f.load(t, Layer{InheritEnv: ptr(on)})
		if err != nil {
			t.Fatal(err)
		}
		eg, notices, err := res.Egress("sh", os.LookupEnv)
		if err != nil || strings.Contains(names(eg), ",llm.corp.example,") != on || strings.Contains(strings.Join(notices, "\n"), "CORP_BASE_URL adds host") != on {
			t.Errorf("inherit_env %v: %s %q %v", on, names(eg), notices, err)
		}
	}
}

func TestLearnIsFlagOnlyInEveryFile(t *testing.T) {
	if _, err := Parse("global", []byte(`egress = "learn"`)); err == nil || !strings.Contains(err.Error(), "flag-only") {
		t.Errorf("global config: %v", err)
	}
	f := newFixture(t, "", "")
	trustWorkspace(t, f, `egress = "learn"`)
	f.writeWorkspace(t, `egress = "learn"`)
	if _, err := f.load(t, Layer{}); err == nil || !strings.Contains(err.Error(), "flag-only") {
		t.Errorf("workspace config: %v", err)
	}
	p := newFixture(t, "", "")
	writeProfile(t, p.paths.GlobalDir, "work", `egress = "learn"`)
	makeProfile(t, p, "work")
	if _, err := p.load(t, Layer{Profile: ptr("work")}); err == nil || !strings.Contains(err.Error(), "flag-only") {
		t.Errorf("profile: %v", err)
	}
}
