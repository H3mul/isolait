package profile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pullEnv returns a declared home, a live home and a manifest path for a seeded profile.
func pullEnv(t *testing.T) (declHome, home, manifest string, merges []Merge) {
	t.Helper()
	decl, srcs, home, manifest := layout(t)
	declHome = filepath.Join(decl, "home")
	return declHome, home, manifest, srcs[0].Merges
}

// 4.3: each refused pattern names the file and is accepted with --force; the size limit applies too.
func TestPullRefusesCredentialLookingFiles(t *testing.T) {
	declHome, home, manifest, merges := pullEnv(t)
	for _, name := range []string{".credentials.json", ".claude.json", "auth.json", ".netrc", ".git-credentials", "id_ed25519", "server.pem", "api.key"} {
		put(t, filepath.Join(home, name), "secret\n", 0o600)
		_, err := Pull(declHome, home, manifest, merges, nil, []string{name}, false)
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: pulled without --force: %v", name, err)
		}
		if _, err := Pull(declHome, home, manifest, merges, nil, []string{name}, true); err != nil {
			t.Errorf("%s: --force refused: %v", name, err)
		}
	}
	put(t, filepath.Join(home, "big.txt"), strings.Repeat("x", maxPull+1), 0o644)
	if _, err := Pull(declHome, home, manifest, merges, nil, []string{"big.txt"}, false); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("size limit: %v", err)
	}
	if _, err := Pull(declHome, home, manifest, merges, nil, []string{"big.txt"}, true); err != nil {
		t.Errorf("--force for a large file: %v", err)
	}
}

func TestPullRefusesEscapesAndLinks(t *testing.T) {
	declHome, home, manifest, merges := pullEnv(t)
	if _, err := Pull(declHome, home, manifest, merges, nil, []string{"../x"}, true); err == nil {
		t.Error("a path outside the home was accepted")
	}
	put(t, filepath.Join(home, "f"), "x", 0o644)
	host := filepath.Join(t.TempDir(), "host")
	put(t, host, "host\n", 0o644)
	os.MkdirAll(declHome, 0o755)
	if err := os.Symlink(host, filepath.Join(declHome, "f")); err != nil {
		t.Fatal(err)
	}
	if _, err := Pull(declHome, home, manifest, merges, nil, []string{"f"}, true); err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("pull wrote through a declared link: %v", err)
	}
	if read(t, host) != "host\n" {
		t.Error("the host file the link points to was changed")
	}
}

// 4.3: a live-only edit promoted by pull reads as in sync afterwards (and push changes nothing).
func TestPullPromotesALiveOnlyEdit(t *testing.T) {
	declHome, home, manifest, _ := pullEnv(t)
	decl := filepath.Dir(declHome)
	srcs := []Source{{Dir: decl}}
	put(t, filepath.Join(declHome, "notes"), "v1\n", 0o644)
	if _, _, err := Sync(srcs, Policy{}, home, manifest, Options{Apply: true}); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(home, "notes"), "v2 from the agent\n", 0o644)
	rows, _, _ := Sync(srcs, Policy{}, home, manifest, Options{})
	if rowOf(t, rows, "notes").State != StateLiveOnly {
		t.Fatal("setup: expected live-only")
	}
	if _, err := Pull(declHome, home, manifest, nil, nil, []string{"notes"}, false); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(declHome, "notes")) != "v2 from the agent\n" {
		t.Error("pull did not copy the live file")
	}
	rows, _, _ = Sync(srcs, Policy{}, home, manifest, Options{})
	if rowOf(t, rows, "notes").State != StateInSync {
		t.Errorf("after pull: %+v", rowOf(t, rows, "notes"))
	}
}

// 4.3: for a merge-json file, pull contributes only the managed keys to the declared file.
func TestPullContributesOnlyManagedKeys(t *testing.T) {
	declHome, home, manifest, _ := pullEnv(t)
	merges := []Merge{{Path: ".claude/settings.json", Keys: []string{"model"}}}
	put(t, filepath.Join(home, ".claude", "settings.json"), `{"model":"opus","projects":{"secret":1}}`, 0o644)
	if _, err := Pull(declHome, home, manifest, merges, nil, []string{".claude/settings.json"}, false); err != nil {
		t.Fatal(err)
	}
	got := keysOf(t, filepath.Join(declHome, ".claude", "settings.json"))
	if len(got) != 1 || got["model"] != `"opus"` {
		t.Errorf("declared file got %v", got)
	}
}

// 7.5: pull knows the credential locations too, relative to the live home, not only the file names.
func TestPullRefusesCredentialLocations(t *testing.T) {
	declHome, home, manifest, merges := pullEnv(t)
	for _, rel := range []string{".docker/config.json", ".config/gh/hosts.yml", ".ssh/config", "tool/credentials"} {
		put(t, filepath.Join(home, rel), "secret\n", 0o600)
		if _, err := Pull(declHome, home, manifest, merges, nil, []string{rel}, false); err == nil || !strings.Contains(err.Error(), rel) {
			t.Errorf("%s: pulled without --force: %v", rel, err)
		}
		if _, err := Pull(declHome, home, manifest, merges, nil, []string{rel}, true); err != nil {
			t.Errorf("%s: --force refused: %v", rel, err)
		}
	}
}

// 7.9: a path that a [[link]] of the profile manages is refused, naming the link, and a push keeps the live edit.
func TestPullRefusesAPathALinkManages(t *testing.T) {
	decl, srcs, home, manifest := layout(t)
	dir := filepath.Join(t.TempDir(), "plugins")
	put(t, filepath.Join(dir, "a.json"), "{}", 0o644)
	srcs[0].Links = []Link{{Src: filepath.Join(dir, "a.json"), Dst: "one.json"}, {Src: dir, Dst: "plugins"}}
	push := func() {
		t.Helper()
		if _, _, err := Sync(srcs, Policy{}, home, manifest, Options{Apply: true}); err != nil {
			t.Fatal(err)
		}
	}
	push()
	for _, rel := range []string{"one.json", "plugins/a.json"} {
		put(t, filepath.Join(home, rel), "edit", 0o644)
		_, err := Pull(filepath.Join(decl, "home"), home, manifest, nil, srcs[0].Links, []string{rel}, true)
		if err == nil || !strings.Contains(err.Error(), "[[link]]") {
			t.Errorf("%s: %v", rel, err)
		}
		if push(); read(t, filepath.Join(home, rel)) != "edit" {
			t.Errorf("%s: the push overwrote the live edit", rel)
		}
	}
}
