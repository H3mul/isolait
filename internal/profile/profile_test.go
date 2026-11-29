package profile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidName(t *testing.T) {
	for _, ok := range []string{"default", "work", "a", "9x", "my-profile_2", strings.Repeat("a", 32)} {
		if err := ValidName(ok); err != nil {
			t.Errorf("%q should be valid: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "../x", "a/b", ".hidden", "-x", "_x", "Work", "a.b", "with space", strings.Repeat("a", 33)} {
		if err := ValidName(bad); err == nil {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func TestPaths(t *testing.T) {
	if got := DeclaredHome("/cfg", "work"); got != "/cfg/profiles/work/home" {
		t.Errorf("declared home %s", got)
	}
	if got := LiveHome("/state", "work"); got != "/state/profiles/work/home" {
		t.Errorf("live home %s", got)
	}
	if got := ManifestPath("/state", "work"); got != "/state/profiles/work/manifest.json" {
		t.Errorf("manifest %s", got)
	}
	if got := ProfileToml("/cfg", "work"); got != "/cfg/profiles/work/profile.toml" {
		t.Errorf("profile.toml %s", got)
	}
}

func TestEnsureDefaultIsCreatedAndIdempotent(t *testing.T) {
	root := t.TempDir()
	cfg, state := filepath.Join(root, "cfg"), filepath.Join(root, "state")
	for i := 0; i < 2; i++ {
		if err := Ensure(cfg, state, Default); err != nil {
			t.Fatalf("pass %d: %v", i, err)
		}
	}
	if fi, err := os.Stat(DeclaredHome(cfg, Default)); err != nil || !fi.IsDir() {
		t.Fatalf("declared home of default not created: %v", err)
	}
	fi, err := os.Stat(LiveHome(state, Default))
	if err != nil || !fi.IsDir() {
		t.Fatalf("live home not created: %v", err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Errorf("live home mode %v, want 0700", fi.Mode().Perm())
	}
	if entries, _ := os.ReadDir(DeclaredHome(cfg, Default)); len(entries) != 0 {
		t.Errorf("declared home of default should start empty, has %d entries", len(entries))
	}
}

func TestEnsureRefusesUnknownNonDefault(t *testing.T) {
	root := t.TempDir()
	cfg, state := filepath.Join(root, "cfg"), filepath.Join(root, "state")
	err := Ensure(cfg, state, "work")
	if err == nil || !strings.Contains(err.Error(), "isolait profile create work") {
		t.Fatalf("want a create hint, got %v", err)
	}
	if _, err := os.Stat(LiveDir(state, "work")); !os.IsNotExist(err) {
		t.Error("a refused profile must not leave a live directory behind")
	}
	os.MkdirAll(DeclaredDir(cfg, "work"), 0o755)
	if err := Ensure(cfg, state, "work"); err != nil {
		t.Fatalf("existing declared profile: %v", err)
	}
	if !Exists(cfg, "work") {
		t.Error("Exists should see the declared directory")
	}
}

func TestEnsureRejectsInvalidName(t *testing.T) {
	root := t.TempDir()
	if err := Ensure(root, root, "../x"); err == nil {
		t.Fatal("path-like name accepted")
	}
}
