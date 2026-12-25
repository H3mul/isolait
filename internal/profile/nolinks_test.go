package profile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The agent can plant symlinks in its live home. The host side never follows one: push, pull and reset refuse
// naming the link, and the host file it points to keeps its content.
func TestAgentPlantedLinksAreNeverFollowed(t *testing.T) {
	decl, srcs, home, manifest := layout(t)
	put(t, filepath.Join(decl, "home", "notes"), "declared\n", 0o644)
	if _, _, err := Sync(srcs, Policy{}, home, manifest, Options{Apply: true}); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	secret := filepath.Join(outside, "id_key")
	put(t, secret, "PRIVATE\n", 0o600)
	os.Remove(filepath.Join(home, "notes"))
	if err := os.Symlink(secret, filepath.Join(home, "notes")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Sync(srcs, Policy{}, home, manifest, Options{}); err == nil || !strings.Contains(err.Error(), "notes") {
		t.Errorf("push/diff followed a planted link: %v", err)
	}
	if _, err := Pull(filepath.Join(decl, "home"), home, manifest, nil, nil, []string{"notes"}, true); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("pull followed a planted link: %v", err)
	}
	if _, err := os.Stat(filepath.Join(decl, "home", "notes")); err != nil || read(t, filepath.Join(decl, "home", "notes")) != "declared\n" {
		t.Error("pull changed the declared file")
	}

	// a planted directory link: the write would go to the directory it points to
	dirOut := filepath.Join(outside, "dir")
	os.MkdirAll(dirOut, 0o755)
	os.Symlink(dirOut, filepath.Join(home, "sub"))
	if _, err := Pull(filepath.Join(decl, "home"), home, manifest, nil, nil, []string{"sub/x"}, true); err == nil {
		t.Error("pull accepted a path through a planted directory link")
	}
	if _, err := Reset(home, manifest, []string{"notes"}, nil, srcs, Policy{}); err == nil || !strings.Contains(err.Error(), "notes") {
		t.Errorf("reset moved a planted link: %v", err)
	}
	if read(t, secret) != "PRIVATE\n" {
		t.Error("the host file behind the planted link changed")
	}
	if _, err := os.Stat(dirOut); err != nil {
		t.Error("the directory behind the planted link vanished")
	}
}
