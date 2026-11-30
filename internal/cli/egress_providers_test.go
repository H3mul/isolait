package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/trust"
)

const seededLine = `egress_providers = ["anthropic", "openrouter"]`

func runProfile(t *testing.T, d deps, args ...string) error {
	t.Helper()
	cmd := profileCmd(d)
	cmd.SetArgs(args)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	return cmd.Execute()
}

// `profile create` seeds the provider defaults; --from copies the source's list; an existing profile is not rewritten.
func TestProfileCreateSeedsAndCopiesProviders(t *testing.T) {
	d, base := testDeps(t)
	gd := filepath.Join(base, "cfg")
	read := func(name string) string {
		b, err := os.ReadFile(profile.ProfileToml(gd, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if err := runProfile(t, d, "create", "work"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read("work"), seededLine) {
		t.Errorf("new profile: %q", read("work"))
	}
	// the user edits the list; a copy takes the edited list, not the seed
	if err := os.WriteFile(profile.ProfileToml(gd, "work"), []byte(`egress_providers = ["npm"]`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runProfile(t, d, "create", "copy", "--from", "work"); err != nil {
		t.Fatal(err)
	}
	if got := read("copy"); !strings.Contains(got, `["npm"]`) || strings.Contains(got, "anthropic") {
		t.Errorf("copy --from work: %q", got)
	}
	if err := runProfile(t, d, "create", "work"); err == nil {
		t.Error("creating an existing profile succeeded")
	}
	if got := read("work"); !strings.Contains(got, `["npm"]`) {
		t.Errorf("an existing profile was rewritten: %q", got)
	}
	if err := runProfile(t, d, "create", "x", "--from", "nope"); err == nil {
		t.Error("--from a missing profile succeeded")
	}
	// --from default before the default profile's first use copies its seed
	if err := runProfile(t, d, "create", "fromdefault", "--from", profile.Default); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read("fromdefault"), seededLine) {
		t.Errorf("--from default before first use: %q", read("fromdefault"))
	}
}

// The default profile is seeded when it is first used, and never again once it exists.
func TestDefaultProfileSeededOnFirstUseOnly(t *testing.T) {
	d, _ := testDeps(t)
	p, _ := d.paths()
	if err := profile.Ensure(p.GlobalDir, p.StateDir, profile.Default); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(profile.ProfileToml(p.GlobalDir, profile.Default))
	if err != nil || !strings.Contains(string(b), seededLine) {
		t.Fatalf("first use: %q %v", b, err)
	}
	if err := os.WriteFile(profile.ProfileToml(p.GlobalDir, profile.Default), []byte("# edited\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := profile.Ensure(p.GlobalDir, p.StateDir, profile.Default); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(profile.ProfileToml(p.GlobalDir, profile.Default)); string(b) != "# edited\n" {
		t.Errorf("an existing default profile was rewritten: %q", b)
	}
}

// A session started with `claude` reaches the anthropic hosts at level tool; with the list emptied, `bash` reaches no
// provider at all. The names are what the engine is given (netd.NewSettings is the engine's own validation).
func TestToolSetReachesTheEngine(t *testing.T) {
	d, base := testDeps(t)
	p, _ := d.paths()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(profile.Ensure(p.GlobalDir, p.StateDir, profile.Default))
	res, err := config.Load(p, base, config.Layer{}, trust.Open(p.StateDir))
	must(err)
	names := func(command string) []string {
		t.Helper()
		eg, _, err := res.Egress(command, os.LookupEnv)
		must(err)
		s, err := netd.NewSettings(eg.Level, eg.Allow, eg.Deny, eg.WildcardsOK, eg.Names)
		must(err)
		var out []string
		for _, r := range s.Names {
			out = append(out, r.Text)
		}
		return out
	}
	if got := strings.Join(names("claude"), ","); !strings.Contains(got, "api.anthropic.com") {
		t.Errorf("claude's tool set lacks anthropic: %s", got)
	}
	if got := strings.Join(names("bash"), ","); strings.Contains(got, "api.openai.com") {
		t.Errorf("bash reaches openai: %s", got)
	}
	// the user empties the seeded list: bash reaches no provider
	must(os.WriteFile(profile.ProfileToml(p.GlobalDir, profile.Default), []byte("egress_providers = []\n"), 0o644))
	res, err = config.Load(p, base, config.Layer{}, trust.Open(p.StateDir))
	must(err)
	if got := names("bash"); len(got) != 0 {
		t.Errorf("bash with an empty list: %v", got)
	}
	if got := strings.Join(names("claude"), ","); !strings.Contains(got, "api.anthropic.com") {
		t.Errorf("claude keeps its mapping: %s", got)
	}
}

// The start output names each selected provider and its sources, and the notices after them.
func TestEgressStartLinesNameProviders(t *testing.T) {
	e := config.EgressConfig{Level: "tool", Names: []string{"api.anthropic.com"},
		Providers: []config.ProviderUse{{Name: "anthropic", From: []string{"profile default", "command claude"}}}}
	got := egressLines(e, []string{"egress: ANTHROPIC_BASE_URL adds host llm.corp.example (forwarded variable)"})
	want := []string{
		"egress: tool + 0 allowed, 0 denied",
		"egress: provider anthropic (from profile default; command claude)",
		"egress: ANTHROPIC_BASE_URL adds host llm.corp.example (forwarded variable)",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("start lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// with no names and no allowed entries the level reaches nothing, and the message says so
	if l := egressLine(config.EgressConfig{Level: "tool"}); !strings.Contains(l, "no endpoints") {
		t.Errorf("empty tool set: %q", l)
	}
}
