package config

import (
	"os"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/trust"
)

func makeProfile(t *testing.T, f fixture, name string) {
	t.Helper()
	must(t, os.MkdirAll(profile.DeclaredDir(f.paths.GlobalDir, name), 0o755))
}

func trustWorkspace(t *testing.T, f fixture, body string) {
	t.Helper()
	must(t, f.tr.Add(trust.Sum([]byte(body)), f.workdir))
}

// 1.3: every combination of the selection sources, highest first: --profile, trusted workspace, global, default.
func TestProfileSelectionPrecedence(t *testing.T) {
	flag := func(s string) Layer { return Layer{Profile: &s} }
	cases := []struct {
		name        string
		global, ws  string // "" means no such file; the workspace file is trusted
		flags       Layer
		wantProfile string
		wantSource  string
	}{
		{"nothing set", "", "", Layer{}, "default", SourceDefault},
		{"global only", "profile = \"personal\"\n", "", Layer{}, "personal", SourceGlobal},
		{"workspace beats global", "profile = \"personal\"\n", "profile = \"work\"\n", Layer{}, "work", SourceWorkspace},
		{"flag beats workspace", "", "profile = \"work\"\n", flag("scratch"), "scratch", SourceFlag},
		{"flag beats global", "profile = \"personal\"\n", "", flag("scratch"), "scratch", SourceFlag},
		{"flag beats all", "profile = \"personal\"\n", "profile = \"work\"\n", flag("scratch"), "scratch", SourceFlag},
		{"workspace without profile falls to global", "profile = \"personal\"\n", "leader = \"ctrl-@\"\n", Layer{}, "personal", SourceGlobal},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, c.global, "")
			for _, n := range []string{"personal", "work", "scratch"} {
				makeProfile(t, f, n)
			}
			if c.ws != "" {
				f.writeWorkspace(t, c.ws)
				trustWorkspace(t, f, c.ws)
			}
			res, err := f.load(t, c.flags)
			must(t, err)
			if res.Profile != c.wantProfile || res.ProfileSource != c.wantSource {
				t.Fatalf("got %q from %q, want %q from %q", res.Profile, res.ProfileSource, c.wantProfile, c.wantSource)
			}
		})
	}
}

// An untrusted workspace config is ignored entirely, so it cannot select a profile either.
func TestUntrustedWorkspaceConfigCannotSelectAProfile(t *testing.T) {
	f := newFixture(t, "", "profile = \"work\"\n")
	makeProfile(t, f, "work")
	res, err := f.load(t, Layer{})
	must(t, err)
	if res.Profile != profile.Default || len(res.Warnings) != 1 {
		t.Fatalf("untrusted selection applied: %q warnings %v", res.Profile, res.Warnings)
	}
}

func TestUnknownProfileNamesItsSourceAndHintsCreate(t *testing.T) {
	f := newFixture(t, "", "profile = \"ghost\"\n")
	trustWorkspace(t, f, "profile = \"ghost\"\n")
	_, err := f.load(t, Layer{})
	if err == nil || !strings.Contains(err.Error(), SourceWorkspace) || !strings.Contains(err.Error(), "isolait profile create ghost") {
		t.Fatalf("want the source and a create hint, got %v", err)
	}
	_, err = f.load(t, Layer{Profile: ptr("nope")})
	if err == nil || !strings.Contains(err.Error(), SourceFlag) {
		t.Fatalf("flag source not named: %v", err)
	}
}

func TestProfileNameIsValidatedWhereItIsRead(t *testing.T) {
	f := newFixture(t, "profile = \"../x\"\n", "")
	if _, err := f.load(t, Layer{}); err == nil || !strings.Contains(err.Error(), `key "profile"`) {
		t.Fatalf("global key not validated: %v", err)
	}
	if _, err := f.load(t, Layer{Profile: ptr("")}); err == nil {
		t.Fatal("empty flag name accepted")
	}
}
