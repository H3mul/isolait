package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/trust"
)

// 2.1: every key a profile.toml must refuse, with the reason the error has to carry.
func TestProfileTomlRejectsKeysItMayNotSet(t *testing.T) {
	cases := map[string]string{
		"leader = \"ctrl-@\"\n":                             `"leader" is accepted only in the global config`,
		"allow_userns = true\n":                             `"allow_userns" is accepted only in the global config`,
		"inherit_env = true\n":                              `"inherit_env" is accepted only in the global config`,
		"max_port_range = 64\n":                             `unknown key "max_port_range"`,
		"allow_sensitive_link = [\"/x\"]\n":                 `"allow_sensitive_link" is accepted only in the global config`,
		"hints = false\n":                                   `"hints" is accepted only in the global config`,
		"profile = \"work\"\n":                              `a profile cannot select a profile`,
		"bogus = 1\n":                                       `unknown key "bogus"`,
		"env = [\"not valid\"]\n":                           `not a valid variable name`,
		"tools = [\"relative\"]\n":                          `clean absolute path`,
		"[limits]\npids = 1\n":                              `must be between 16`,
		"extends = \"../x\"\n":                              `"extends"`,
		"[[link]]\nsrc = \"relative/x\"\ndst = \"a\"\n":     `must be an absolute path`,
		"[[link]]\nsrc = \"/x\"\ndst = \"../escape\"\n":     `"link[0]"`,
		"[[merge]]\npath = \"a.json\"\n":                    `must list at least one top-level key`,
		"[[merge]]\npath = \"../a.json\"\nkeys = [\"k\"]\n": `"merge[0].path"`,
	}
	for body, want := range cases {
		_, err := ParseProfile("profile.toml", []byte(body))
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "profile.toml") {
			t.Errorf("%q: want an error containing %q and naming the file, got %v", body, want, err)
		}
	}
}

func TestProfileTomlAcceptsItsKeys(t *testing.T) {
	pf, err := ParseProfile("profile.toml", []byte(`
extends = "default"
env = ["GITHUB_TOKEN"]
tools = ["/opt/tc"]
inherit_path = true
[limits]
pids = 512
[[link]]
src = "/home/me/.gitconfig"
dst = ".gitconfig"
[[merge]]
path = ".claude/settings.json"
keys = ["enabledPlugins", "model"]
`))
	if err != nil {
		t.Fatal(err)
	}
	if pf.Extends != "default" || !reflect.DeepEqual(pf.Settings.Env, []string{"GITHUB_TOKEN"}) || *pf.Settings.Limits.Pids != 512 {
		t.Fatalf("settings: %+v", pf)
	}
	if want := []profile.Link{{Src: "/home/me/.gitconfig", Dst: ".gitconfig"}}; !reflect.DeepEqual(pf.Source.Links, want) {
		t.Errorf("links %+v", pf.Source.Links)
	}
	if len(pf.Source.Merges) != 1 || pf.Source.Merges[0].Path != ".claude/settings.json" {
		t.Errorf("merges %+v", pf.Source.Merges)
	}
	home, _ := os.UserHomeDir()
	pf, err = ParseProfile("profile.toml", []byte("[[link]]\nsrc = \"~/.gitconfig\"\ndst = \"g\"\n"))
	if err != nil || pf.Source.Links[0].Src != filepath.Join(home, ".gitconfig") {
		t.Fatalf("~ not expanded: %+v %v", pf, err)
	}
}

func writeProfile(t *testing.T, globalDir, name, body string) {
	t.Helper()
	must(t, os.MkdirAll(profile.DeclaredDir(globalDir, name), 0o755))
	must(t, os.WriteFile(profile.ProfileToml(globalDir, name), []byte(body), 0o644))
}

func TestExtendsChainIsOrderedAndChecked(t *testing.T) {
	cfg := t.TempDir()
	must(t, os.MkdirAll(profile.DeclaredDir(cfg, "base"), 0o755))
	must(t, os.MkdirAll(profile.DeclaredDir(cfg, profile.Default), 0o755))
	writeProfile(t, cfg, "work", "extends = \"base\"\n")
	writeProfile(t, cfg, "base", "env = [\"X\"]\n")
	chain, err := ProfileChain(cfg, "work")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range chain {
		names = append(names, c.Name)
	}
	if !reflect.DeepEqual(names, []string{"base", "work"}) {
		t.Fatalf("chain order %v, want parent first", names)
	}

	writeProfile(t, cfg, "a", "extends = \"b\"\n")
	writeProfile(t, cfg, "b", "extends = \"a\"\n")
	if _, err := ProfileChain(cfg, "a"); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Errorf("cycle not refused: %v", err)
	}
	writeProfile(t, cfg, "orphan", "extends = \"ghost\"\n")
	if _, err := ProfileChain(cfg, "orphan"); err == nil || !strings.Contains(err.Error(), "ghost") {
		t.Errorf("missing parent not refused: %v", err)
	}
	if chain, err := ProfileChain(cfg, profile.Default); err != nil || len(chain) != 1 || chain[0].Name != profile.Default {
		t.Errorf("a profile without profile.toml is an empty profile: %+v %v", chain, err)
	}
}

// 2.1: env, tools and limits follow flags > trusted workspace config > profile > global config > defaults.
func TestProfileSettingsPrecedence(t *testing.T) {
	f := newFixture(t, "env = [\"G\"]\n[limits]\npids = 100\nmemory = \"1G\"\n", "")
	writeProfile(t, f.paths.GlobalDir, "work", "env = [\"P\"]\n[limits]\npids = 200\nmemory = \"2G\"\ncpu = \"50%\"\n")
	ws := "env = [\"W\"]\n[limits]\nmemory = \"3G\"\n"
	f.writeWorkspace(t, ws)
	trustWorkspace(t, f, ws)
	res, err := f.load(t, Layer{Profile: ptr("work"), Env: []string{"F"}})
	must(t, err)
	c := res.Config
	if !reflect.DeepEqual(c.Env, []string{"G", "P", "W", "F"}) {
		t.Errorf("env %v: lists extend lowest first", c.Env)
	}
	if c.Limits.Pids != 200 || c.Limits.Memory != "3G" || c.Limits.CPU != "50%" {
		t.Errorf("limits %+v: profile beats global, workspace beats profile", c.Limits)
	}
}

// 2.2: a trusted workspace config may select a profile, never define one or add links or merges.
func TestWorkspaceMayNotDefineProfileContent(t *testing.T) {
	cases := map[string]string{ // body -> the error must say why
		"[[link]]\nsrc = \"/etc/passwd\"\ndst = \"x\"\n": "defined by the user",
		"[[merge]]\npath = \"a.json\"\nkeys = [\"k\"]\n": "defined by the user",
		"extends = \"default\"\n":                        "defined by the user",
		"[profiles.work]\nenv = [\"X\"]\n":               "unknown key",
	}
	for body, want := range cases {
		f := newFixture(t, "", body)
		trustWorkspace(t, f, body)
		_, err := f.load(t, Layer{})
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), ".isolait/config") {
			t.Errorf("%q: want %q and the file named, got %v", body, want, err)
		}
	}
}

// A hostile repository's config is ignored until trusted, so its links and merges do no harm and raise no error.
func TestHostileUntrustedWorkspaceIsIgnored(t *testing.T) {
	f := newFixture(t, "", "[[link]]\nsrc = \"/etc/passwd\"\ndst = \"x\"\n")
	res, err := f.load(t, Layer{})
	must(t, err)
	if len(res.Warnings) != 1 {
		t.Errorf("warnings %v", res.Warnings)
	}
}

// Changing a trusted workspace config revokes its trust (the content hash no longer matches).
func TestEditingTrustedWorkspaceRevokesTrust(t *testing.T) {
	body := "profile = \"work\"\n"
	f := newFixture(t, "", body)
	makeProfile(t, f, "work")
	trustWorkspace(t, f, body)
	res, err := f.load(t, Layer{})
	must(t, err)
	if res.Profile != "work" {
		t.Fatalf("trusted selection not applied: %q", res.Profile)
	}
	f.writeWorkspace(t, "profile = \"other\"\n")
	res, err = f.load(t, Layer{})
	must(t, err)
	if res.Profile != "default" || len(res.Warnings) != 1 {
		t.Errorf("edited config still trusted: %q %v", res.Profile, res.Warnings)
	}
}

// 7.8: a trusted workspace config cannot set a global-only key either, whatever its value.
func TestWorkspaceMayNotSetGlobalOnlyKeys(t *testing.T) {
	for _, body := range []string{"allow_userns = true\n", "allow_userns = false\n", "inherit_env = true\n", "leader = \"ctrl-a\"\n", "hints = false\n",
		"allow_sensitive_link = [\"/x\"]\n"} {
		f := newFixture(t, "", body)
		must(t, f.tr.Add(trust.Sum([]byte(body)), "x"))
		key, _, _ := strings.Cut(body, " ")
		_, err := f.load(t, Layer{})
		if err == nil || !strings.Contains(err.Error(), WorkspaceDir+"/"+FileName) || !strings.Contains(err.Error(), `"`+key+`" is accepted only in the global config`) {
			t.Errorf("%q: %v", body, err)
		}
	}
}

// 7.7: max_port_range is gone: nothing read it.
func TestMaxPortRangeIsUnknown(t *testing.T) {
	if _, err := Parse("cfg", []byte("max_port_range = 64\n")); err == nil || !strings.Contains(err.Error(), `unknown key "max_port_range"`) {
		t.Errorf("%v", err)
	}
}
