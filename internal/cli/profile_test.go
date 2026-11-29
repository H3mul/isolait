package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/profile"
)

// 4.1: create, list, show, path, edit and delete through the command tree; delete refuses default and a profile
// in use, and without --yes it removes nothing.
func TestProfileCommands(t *testing.T) {
	d, base := testDeps(t)
	cfg, state := base+"/cfg", base+"/state"

	out, err := run(t, d, "profile", "create", "work")
	if err != nil || !strings.Contains(out, "created profile work") {
		t.Fatalf("create: %v %q", err, out)
	}
	if !profile.Exists(cfg, "work") {
		t.Fatal("create left no declared directory")
	}
	if _, err := os.Stat(profile.ProfileToml(cfg, "work")); err != nil {
		t.Errorf("a new profile has an empty profile.toml to edit: %v", err)
	}
	if _, err := run(t, d, "profile", "create", "work"); err == nil {
		t.Error("creating an existing profile succeeded")
	}
	if _, err := run(t, d, "profile", "create", "../x"); err == nil {
		t.Error("an invalid name was accepted")
	}

	// --from copies the declared part, symlinks included
	os.WriteFile(filepath.Join(profile.DeclaredHome(cfg, "work"), ".bashrc"), []byte("work\n"), 0o644)
	os.Symlink("/nonexistent-target", filepath.Join(profile.DeclaredHome(cfg, "work"), "lnk"))
	if _, err := run(t, d, "profile", "create", "copy", "--from", "work"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(profile.DeclaredHome(cfg, "copy"), ".bashrc")); string(b) != "work\n" {
		t.Errorf("--from did not copy: %q", b)
	}
	if target, err := os.Readlink(filepath.Join(profile.DeclaredHome(cfg, "copy"), "lnk")); err != nil || target != "/nonexistent-target" {
		t.Errorf("--from did not keep the symlink: %q %v", target, err)
	}

	out, err = run(t, d, "profile", "list")
	if err != nil || !strings.Contains(out, "work") || !strings.Contains(out, "default") {
		t.Errorf("list: %v %q", err, out)
	}
	if out, err = run(t, d, "profile", "show", "work"); err != nil || !strings.Contains(out, profile.LiveHome(state, "work")) {
		t.Errorf("show: %v %q", err, out)
	}
	if out, err = run(t, d, "profile", "path", "work"); err != nil || strings.TrimSpace(out) != profile.LiveHome(state, "work") {
		t.Errorf("path defaults to the live home: %v %q", err, out)
	}
	if out, _ = run(t, d, "profile", "path", "work", "--declared"); strings.TrimSpace(out) != profile.DeclaredDir(cfg, "work") {
		t.Errorf("path --declared: %q", out)
	}
	if _, err := run(t, d, "profile", "show", "ghost"); err == nil || !strings.Contains(err.Error(), "isolait profile create ghost") {
		t.Errorf("show of a missing profile: %v", err)
	}

	if _, err := run(t, d, "profile", "delete", "default", "--yes"); err == nil || !strings.Contains(err.Error(), "cannot be deleted") {
		t.Errorf("default was deletable: %v", err)
	}
	if _, err := run(t, d, "profile", "delete", "work"); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("delete without --yes: %v", err)
	}
	if !profile.Exists(cfg, "work") {
		t.Fatal("a refused delete removed the profile")
	}

	t.Setenv("EDITOR", "")
	if out, err := run(t, d, "profile", "edit", "work"); err != nil || strings.TrimSpace(out) != profile.DeclaredDir(cfg, "work") {
		t.Errorf("edit without $EDITOR prints the declared path: %v %q", err, out)
	}

	// a session that uses the profile blocks delete
	fakeSession(t, base, "/work/p") // its status says profile work
	if _, err := run(t, d, "profile", "delete", "work", "--yes"); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("delete while in use: %v", err)
	}
}
