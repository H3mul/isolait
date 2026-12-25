package config

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/trust"

	"github.com/H3mul/isolait/internal/profile"
)

// The four tiers of the egress keys, each with its own level. Flags beat the trusted workspace config, which beats
// the profile, which beats the global config; the level is a scalar, so the highest tier that sets it wins.
// The lists extend across all four.
func TestEgressLevelPrecedenceForEveryCombination(t *testing.T) {
	tiers := []struct {
		name  string
		layer Layer
	}{
		{"global", Layer{Egress: ptr("internet")}},
		{"profile", Layer{Egress: ptr("safe")}},
		{"workspace", Layer{Egress: ptr("tool")}},
		{"flags", Layer{Egress: ptr("lan")}},
	}
	for mask := 0; mask < 1<<len(tiers); mask++ {
		var layers []Layer
		want := "tool" // the default
		var set []string
		for i, tr := range tiers {
			if mask&(1<<i) != 0 {
				layers = append(layers, tr.layer)
				want = *tr.layer.Egress
				set = append(set, tr.name)
			} else {
				layers = append(layers, Layer{})
			}
		}
		if got := Resolve(layers...).Egress.Level; got != want {
			t.Errorf("tiers set %v: level %q, want %q", set, got, want)
		}
	}
}

func TestEgressListsExtendAcrossEveryTier(t *testing.T) {
	c := Resolve(
		Layer{EgressDeny: []string{"bad.example"}, EgressAllow: []string{"a.example"}},
		Layer{EgressDeny: []string{"worse.example"}, EgressAllow: []string{"a.example", "b.example"}},
		Layer{EgressAllow: []string{"203.0.113.0/24"}},
		Layer{EgressDeny: []string{"bad.example", "cdn.example"}, EgressAllow: []string{"*.c.example"}},
	).Egress
	if !reflect.DeepEqual(c.Deny, []string{"bad.example", "worse.example", "cdn.example"}) {
		t.Errorf("deny %v: entries from every tier apply, without duplicates", c.Deny)
	}
	if !reflect.DeepEqual(c.Allow, []string{"a.example", "b.example", "203.0.113.0/24", "*.c.example"}) {
		t.Errorf("allow %v", c.Allow)
	}
}

// The same precedence through the real files: a profile, a trusted workspace config, and a flag.
func TestEgressThroughLoad(t *testing.T) {
	f := newFixture(t, "egress = \"internet\"\negress_deny = [\"bad.example\"]\n", "")
	writeProfile(t, f.paths.GlobalDir, "work", "egress = \"safe\"\negress_allow = [\"api.example\"]\n")
	ws := "egress = \"tool\"\negress_deny = [\"worse.example\"]\n"
	f.writeWorkspace(t, ws)
	trustWorkspace(t, f, ws)

	res, err := f.load(t, Layer{Profile: ptr("work")})
	must(t, err)
	if res.Config.Egress.Level != "tool" {
		t.Errorf("the trusted workspace config beats the profile and the global config: level %q", res.Config.Egress.Level)
	}
	if !reflect.DeepEqual(res.Config.Egress.Deny, []string{"bad.example", "worse.example"}) || !reflect.DeepEqual(res.Config.Egress.Allow, []string{"api.example"}) {
		t.Errorf("lists %+v: they extend across tiers", res.Config.Egress)
	}
	res, err = f.load(t, Layer{Profile: ptr("work"), Egress: ptr("lan")})
	must(t, err)
	if res.Config.Egress.Level != "lan" {
		t.Errorf("a flag beats the workspace config: level %q", res.Config.Egress.Level)
	}
}

// Every rejection names the file and the key, and the rule that refused it.
func TestEgressRejectionsNameFileAndKey(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{"unknown level", `egress = "everything"`, `cfg: key "egress"`},
		{"level with case", `egress = "Tool"`, `cfg: key "egress"`},
		{"scheme in allow", "egress_allow = [\"https://example.com\"]", `cfg: key "egress_allow"`},
		{"port in deny", "egress_deny = [\"example.com:443\"]", `cfg: key "egress_deny"`},
		{"path in allow", "egress_allow = [\"example.com/x\"]", `cfg: key "egress_allow"`},
		{"bad CIDR", "egress_allow = [\"203.0.113.1/24\"]", `cfg: key "egress_allow"`},
		{"uppercase", "egress_deny = [\"Example.com\"]", `cfg: key "egress_deny"`},
		{"bad wildcard override", "egress_allow_wildcards_ok = [\"*example.com\"]", `cfg: key "egress_allow_wildcards_ok"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse("cfg", []byte(tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestEgressKeysInAProfileAndWorkspaceAreHeldToTheirTier(t *testing.T) {
	// a profile may set any level, lan included, and may add lists but not the global-only wildcard override
	pf, err := ParseProfile("work/profile.toml", []byte("egress = \"lan\"\negress_allow = [\"a.example\"]\n"))
	if err != nil || *pf.Settings.Egress != "lan" {
		t.Fatalf("a profile setting lan: %v", err)
	}
	if _, err := ParseProfile("work/profile.toml", []byte("egress_allow_wildcards_ok = [\"*.github.io\"]\n")); err == nil || !strings.Contains(err.Error(), `"egress_allow_wildcards_ok"`) || !strings.Contains(err.Error(), "global config") {
		t.Errorf("a profile set the global-only wildcard override: %v", err)
	}
	// a workspace config may set any level but lan, and may not set the wildcard override
	if _, err := ParseWorkspace("ws/.isolait/config", []byte("egress = \"lan\"\n")); err == nil || !strings.Contains(err.Error(), `ws/.isolait/config: key "egress"`) || !strings.Contains(err.Error(), "lan") {
		t.Errorf("a workspace config set lan: %v", err)
	}
	for _, level := range []string{"tool", "safe", "internet"} {
		if _, err := ParseWorkspace("ws", []byte("egress = \""+level+"\"\n")); err != nil {
			t.Errorf("a workspace config may set %s: %v", level, err)
		}
	}
	if _, err := ParseWorkspace("ws", []byte("egress_allow_wildcards_ok = [\"*.github.io\"]\n")); err == nil || !strings.Contains(err.Error(), `"egress_allow_wildcards_ok"`) {
		t.Errorf("a workspace config set the wildcard override: %v", err)
	}
}

func TestWorkspaceLanIsRefusedThroughLoadAndNamedInTrust(t *testing.T) {
	ws := "egress = \"lan\"\n"
	f := newFixture(t, "", ws)
	trustWorkspace(t, f, ws)
	_, err := f.load(t, Layer{})
	if err == nil || !strings.Contains(err.Error(), filepath.Join(f.workdir, WorkspaceDir, FileName)) || !strings.Contains(err.Error(), `key "egress"`) {
		t.Fatalf("a trusted workspace config with lan: %v", err)
	}
	// an untrusted one is ignored, not parsed: it never widens anything
	f2 := newFixture(t, "", ws)
	res, err := f2.load(t, Layer{})
	if err != nil || res.Config.Egress.Level != "tool" {
		t.Errorf("an untrusted workspace config with lan: level %q, %v", res.Config.Egress.Level, err)
	}
}

// A user-content wildcard in an allow list is refused in whichever tier it is written, naming that tier's file, unless
// the global config's egress_allow_wildcards_ok names it.
func TestUserContentWildcardsAreCheckedPerTier(t *testing.T) {
	f := newFixture(t, "", "")
	_, err := f.load(t, Layer{EgressAllow: []string{"*.pages.dev"}})
	if err == nil || !strings.Contains(err.Error(), "command-line flags") || !strings.Contains(err.Error(), "*.pages.dev") {
		t.Fatalf("a flag with a user-content wildcard: %v", err)
	}

	g := newFixture(t, "", "")
	writeProfile(t, g.paths.GlobalDir, "work", "egress_allow = [\"*.github.io\"]\n")
	_, err = g.load(t, Layer{Profile: ptr("work")})
	wantFile := profile.ProfileToml(g.paths.GlobalDir, "work")
	if err == nil || !strings.Contains(err.Error(), wantFile) || !strings.Contains(err.Error(), "anyone can publish") {
		t.Fatalf("a profile with a user-content wildcard: %v", err)
	}

	// the global config names the entry: accepted everywhere
	h := newFixture(t, "egress_allow_wildcards_ok = [\"*.github.io\"]\n", "")
	writeProfile(t, h.paths.GlobalDir, "work", "egress_allow = [\"*.github.io\"]\n")
	if _, err := h.load(t, Layer{Profile: ptr("work"), EgressAllow: []string{"*.github.io"}}); err != nil {
		t.Errorf("an overridden entry was refused: %v", err)
	}
	// the override names one entry only
	if _, err := h.load(t, Layer{EgressAllow: []string{"*.pages.dev"}}); err == nil {
		t.Error("an override for one entry accepted another")
	}
}

func TestFlagLevelIsValidatedLikeAFile(t *testing.T) {
	f := newFixture(t, "", "")
	if _, err := f.load(t, Layer{Egress: ptr("everything")}); err == nil || !strings.Contains(err.Error(), "command-line flags") || !strings.Contains(err.Error(), `key "egress"`) {
		t.Errorf("a bad level from a flag: %v", err)
	}
	if _, err := f.load(t, Layer{Egress: ptr("lan")}); err != nil {
		t.Errorf("lan from a flag: %v", err)
	}
}

// egress-policy 7.4: a committed config cannot open a private address: an entry that overlaps a private range is an
// error naming the file, the key and where it may go. The user's own sources may.
func TestPrivateAddressesOpenOnlyFromWhatTheUserOwns(t *testing.T) {
	for _, entry := range []string{"192.168.1.50", "10.0.0.0/8", "0.0.0.0/0", "192.0.0.0/8", "100.64.0.1", "169.254.1.1"} {
		body := "egress_allow = [\"" + entry + "\"]\n"
		f := newFixture(t, "", body)
		must(t, f.tr.Add(trust.Sum([]byte(body)), "x"))
		_, err := f.load(t, Layer{})
		if err == nil {
			t.Errorf("a committed config opened %s", entry)
			continue
		}
		for _, want := range []string{WorkspaceDir + "/" + FileName, `"egress_allow"`, entry, "--egress-allow", "profile", "global config"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: the error does not name %q: %v", entry, want, err)
			}
		}
		if _, err := Parse("global", []byte(body)); err != nil {
			t.Errorf("global config, %s: %v", entry, err)
		}
		if _, err := ParseProfile("profile.toml", []byte(body)); err != nil {
			t.Errorf("profile, %s: %v", entry, err)
		}
		f = newFixture(t, "", "")
		if _, err := f.load(t, Layer{EgressAllow: []string{entry}}); err != nil {
			t.Errorf("flag, %s: %v", entry, err)
		}
	}
	if _, err := ParseWorkspace("ws", []byte("egress_allow = [\"203.0.113.0/24\", \"8.8.8.8\", \"a.example\"]\negress_deny = [\"10.0.0.0/8\"]\n")); err != nil {
		t.Errorf("public entries and denies are still accepted: %v", err)
	}
}
