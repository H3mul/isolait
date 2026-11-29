package profile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	os.Chmod(path, mode)
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// layout returns a chain of one declared directory and the paths of its home, live home and manifest.
func layout(t *testing.T) (decl string, srcs []Source, home, manifest string) {
	t.Helper()
	root := t.TempDir()
	decl = filepath.Join(root, "cfg", "profiles", "work")
	home = filepath.Join(root, "state", "profiles", "work", "home")
	manifest = filepath.Join(root, "state", "profiles", "work", "manifest.json")
	os.MkdirAll(home, 0o700)
	return decl, []Source{{Dir: decl}}, home, manifest
}

// 2.3: skeleton, then the declared files; existing live files are kept; the manifest records what was created.
func TestSeedOrderKeepsLiveFilesAndWritesTheManifest(t *testing.T) {
	decl, srcs, home, manifest := layout(t)
	put(t, filepath.Join(decl, "home", ".gitconfig"), "[user]\n", 0o644)
	put(t, filepath.Join(decl, "home", ".config/app/x.toml"), "nested\n", 0o600)
	put(t, filepath.Join(home, ".profile"), "customised\n", 0o644) // a live file that exists is never overwritten
	base := map[string][]byte{".bashrc": []byte("skel\n"), ".profile": []byte("skel profile\n"), ".gitconfig": []byte("skel gitconfig\n")}
	if err := Seed(home, manifest, base, srcs); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(home, ".bashrc")) != "skel\n" {
		t.Error("skeleton file not seeded")
	}
	if read(t, filepath.Join(home, ".gitconfig")) != "[user]\n" {
		t.Error("the declared file must override the skeleton")
	}
	if read(t, filepath.Join(home, ".config/app/x.toml")) != "nested\n" {
		t.Error("nested declared file not seeded")
	}
	if read(t, filepath.Join(home, ".profile")) != "customised\n" {
		t.Error("existing live file overwritten")
	}
	if fi, _ := os.Stat(filepath.Join(home, ".config/app/x.toml")); fi.Mode().Perm() != 0o600 {
		t.Errorf("declared mode not kept: %v", fi.Mode().Perm())
	}
	m, err := LoadManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Files[".gitconfig"].SHA256; got != Sum([]byte("[user]\n")) {
		t.Errorf("manifest hash for .gitconfig: %q", got)
	}
	if _, ok := m.Files[".profile"]; ok {
		t.Error("a live file that existed is not recorded as applied")
	}
	if _, ok := m.Files[".bashrc"]; ok {
		t.Error("skeleton files are not part of the declared part")
	}
	if fi, _ := os.Stat(manifest); fi.Mode().Perm() != 0o600 {
		t.Errorf("manifest mode %v", fi.Mode().Perm())
	}
}

// Editing the declared tree after the first seed changes nothing: a seeded home is never read again.
func TestSeededHomeNeverReadsTheDeclaredPartAgain(t *testing.T) {
	decl, srcs, home, manifest := layout(t)
	put(t, filepath.Join(decl, "home", "a"), "one\n", 0o644)
	if err := Seed(home, manifest, nil, srcs); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(decl, "home", "a"), "two\n", 0o644)
	put(t, filepath.Join(decl, "home", "b"), "new\n", 0o644)
	if err := Seed(home, manifest, nil, srcs); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(home, "a")) != "one\n" {
		t.Error("a second seed rewrote a live file")
	}
	if _, err := os.Stat(filepath.Join(home, "b")); !os.IsNotExist(err) {
		t.Error("a file added to the declared part reached a seeded home")
	}
	if !Seeded(filepath.Dir(filepath.Dir(filepath.Dir(home))), "work") {
		t.Error("Seeded does not see the manifest")
	}
}

// A symlink in the declared tree is not followed here (links are resolved by push), and a symlinked directory
// cannot lead the seed outside the declared home.
func TestDeclaredSymlinksAreNeverFollowedBySeeding(t *testing.T) {
	decl, srcs, home, manifest := layout(t)
	outside := t.TempDir()
	put(t, filepath.Join(outside, "secret"), "host secret\n", 0o600)
	put(t, filepath.Join(decl, "home", "real"), "ok\n", 0o644)
	if err := os.Symlink(outside, filepath.Join(decl, "home", "evil")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(decl, "home", "linked")); err != nil {
		t.Fatal(err)
	}
	if err := Seed(home, manifest, nil, srcs); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"evil/secret", "linked"} {
		if _, err := os.Lstat(filepath.Join(home, p)); !os.IsNotExist(err) {
			t.Errorf("%s was followed into the seeded home", p)
		}
	}
	if read(t, filepath.Join(home, "real")) != "ok\n" {
		t.Error("regular file not seeded")
	}
}

// The declared tree is read in layers: the parent first, the child overrides it.
func TestSeedLayersParentThenChild(t *testing.T) {
	root := t.TempDir()
	parent, child := filepath.Join(root, "base"), filepath.Join(root, "work")
	put(t, filepath.Join(parent, "home", "x"), "parent\n", 0o644)
	put(t, filepath.Join(parent, "home", "y"), "parent-y\n", 0o644)
	put(t, filepath.Join(child, "home", "x"), "child\n", 0o644)
	home, manifest := filepath.Join(root, "live"), filepath.Join(root, "manifest.json")
	os.MkdirAll(home, 0o700)
	if err := Seed(home, manifest, nil, []Source{{Dir: parent}, {Dir: child}}); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(home, "x")) != "child\n" || read(t, filepath.Join(home, "y")) != "parent-y\n" {
		t.Error("layers not applied parent first")
	}
}

// Sizes are capped like the skeleton's: a declared file over the cap is an error that names it.
func TestDeclaredCapsAreEnforced(t *testing.T) {
	decl, srcs, _, _ := layout(t)
	put(t, filepath.Join(decl, "home", "big"), strings.Repeat("x", maxFile+1), 0o644)
	if _, err := Declared(srcs); err == nil || !strings.Contains(err.Error(), "big") {
		t.Fatalf("oversized file not refused by name: %v", err)
	}
}

// World-writable bits are dropped from declared files; setuid and setgid never survive the mode.
func TestDeclaredModesAreSanitised(t *testing.T) {
	decl, srcs, _, _ := layout(t)
	put(t, filepath.Join(decl, "home", "f"), "x", 0o666)
	put(t, filepath.Join(decl, "home", "s"), "x", 0o755)
	os.Chmod(filepath.Join(decl, "home", "s"), 0o4755)
	got, err := Declared(srcs)
	if err != nil {
		t.Fatal(err)
	}
	if got["f"].Mode != 0o664 { // only the world-writable bit goes
		t.Errorf("world-writable bit kept: %v", got["f"].Mode)
	}
	if got["s"].Mode != 0o755 {
		t.Errorf("setuid bit kept: %v", got["s"].Mode)
	}
}

// Paths that try to leave the home are refused wherever a path from a profile is used.
func TestCleanRelRefusesEscapes(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "../x", "/etc/passwd"} {
		if _, err := CleanRel(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if got, err := CleanRel("./.config//app/x"); err != nil || got != ".config/app/x" {
		t.Errorf("clean path: %q %v", got, err)
	}
}
