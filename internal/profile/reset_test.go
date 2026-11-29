package profile

import (
	"os"
	"path/filepath"
	"testing"
)

// 4.4: reset rebuilds the live home from the declared part; kept paths survive with their content.
func TestResetReseedsAndKeepsPaths(t *testing.T) {
	decl, srcs, home, manifest := layout(t)
	put(t, filepath.Join(decl, "home", ".bashrc"), "declared\n", 0o644)
	if _, err := Seed(home, manifest, nil, srcs, Policy{}); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(home, ".claude.json"), "login\n", 0o600)
	put(t, filepath.Join(home, ".cache", "x"), "cache\n", 0o644)
	put(t, filepath.Join(home, ".bashrc"), "agent edit\n", 0o644)

	if _, err := Reset(home, manifest, []string{".claude.json", "absent"}, nil, srcs, Policy{}); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(home, ".claude.json")) != "login\n" {
		t.Error("kept path lost")
	}
	if fi, _ := os.Stat(filepath.Join(home, ".claude.json")); fi.Mode().Perm() != 0o600 {
		t.Errorf("kept path mode %v", fi.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(home, ".cache")); !os.IsNotExist(err) {
		t.Error("a path that was not kept survived the reset")
	}
	if read(t, filepath.Join(home, ".bashrc")) != "declared\n" {
		t.Error("the reseed did not restore the declared file")
	}
	if !Seeded(filepath.Dir(filepath.Dir(filepath.Dir(home))), "work") {
		t.Error("the reseeded home has no manifest")
	}
	if entries, _ := os.ReadDir(filepath.Dir(home)); len(entries) != 0 && !hasOnly(entries, "manifest.json", "home") {
		t.Errorf("reset left scratch behind: %v", entries)
	}
}

func hasOnly(entries []os.DirEntry, names ...string) bool {
	ok := map[string]bool{}
	for _, n := range names {
		ok[n] = true
	}
	for _, e := range entries {
		if !ok[e.Name()] {
			return false
		}
	}
	return true
}
