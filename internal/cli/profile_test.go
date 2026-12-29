package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/config"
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

// 4.2 through the command tree: push is a dry run unless --yes; the table names each path and its state.
func TestProfilePushAndDiffCommands(t *testing.T) {
	d, base := testDeps(t)
	cfg, state := base+"/cfg", base+"/state"
	if _, err := run(t, d, "profile", "create", "work"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(profile.DeclaredHome(cfg, "work"), ".bashrc"), []byte("one\n"), 0o644)

	out, err := run(t, d, "profile", "push", "work")
	if err != nil || !strings.Contains(out, ".bashrc") || !strings.Contains(out, "new") || !strings.Contains(out, "dry run") {
		t.Fatalf("dry run: %v %q", err, out)
	}
	if _, err := os.Stat(filepath.Join(profile.LiveHome(state, "work"), ".bashrc")); err == nil {
		t.Fatal("a dry run wrote the live home")
	}
	if _, err := run(t, d, "profile", "push", "work", "--yes", "--dry-run"); err == nil {
		t.Error("--yes and --dry-run were both accepted")
	}
	if out, err = run(t, d, "profile", "push", "work", "--yes"); err != nil || !strings.Contains(out, "pushed") {
		t.Fatalf("push --yes: %v %q", err, out)
	}
	os.WriteFile(filepath.Join(profile.DeclaredHome(cfg, "work"), ".bashrc"), []byte("two\n"), 0o644)
	if out, err = run(t, d, "profile", "diff", "work"); err != nil || !strings.Contains(out, "behind") {
		t.Fatalf("diff: %v %q", err, out)
	}
	if out, _ = run(t, d, "profile", "push", "work", "--yes"); !strings.Contains(out, "pushed") {
		t.Fatalf("push: %q", out)
	}
	if b, _ := os.ReadFile(filepath.Join(profile.LiveHome(state, "work"), ".bashrc")); string(b) != "two\n" {
		t.Errorf("live file after push: %q", b)
	}
}

// 4.3 through the command tree: a credential-looking file is refused without --force; a plain one is promoted.
func TestProfilePullCommand(t *testing.T) {
	d, base := testDeps(t)
	cfg, state := base+"/cfg", base+"/state"
	run(t, d, "profile", "create", "work")
	os.MkdirAll(profile.LiveHome(state, "work"), 0o700)
	os.WriteFile(filepath.Join(profile.LiveHome(state, "work"), ".claude.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(profile.LiveHome(state, "work"), "notes"), []byte("n\n"), 0o644)
	if _, err := run(t, d, "profile", "pull", "work", ".claude.json"); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("credential file pulled: %v", err)
	}
	if out, err := run(t, d, "profile", "pull", "work", "notes"); err != nil || !strings.Contains(out, "pulled notes") {
		t.Fatalf("pull: %v %q", err, out)
	}
	if b, _ := os.ReadFile(filepath.Join(profile.DeclaredHome(cfg, "work"), "notes")); string(b) != "n\n" {
		t.Errorf("declared copy: %q", b)
	}
}

// 4.4: reset needs --yes and is refused while a session uses the profile.
func TestProfileResetGuards(t *testing.T) {
	d, base := testDeps(t)
	run(t, d, "profile", "create", "work")
	if _, err := run(t, d, "profile", "reset", "work"); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("reset without --yes: %v", err)
	}
	fakeSession(t, base, "/work/p")
	if _, err := run(t, d, "profile", "reset", "work", "--yes"); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("reset while in use: %v", err)
	}
}

// 4.7 through the command tree: the reminder appears after a declared edit, not after a push, and hints = false
// silences it.
func TestPushReminderAndHintsSwitch(t *testing.T) {
	t.Setenv("EDITOR", "") // profile edit prints the path instead of opening the caller's editor
	d, base := testDeps(t)
	cfg, state := base+"/cfg", base+"/state"
	run(t, d, "profile", "create", "work")
	os.WriteFile(filepath.Join(profile.DeclaredHome(cfg, "work"), ".bashrc"), []byte("one\n"), 0o644)
	if _, err := run(t, d, "profile", "push", "work", "--yes"); err != nil {
		t.Fatal(err)
	}
	p := config.Paths{GlobalDir: cfg, StateDir: state}
	if h, _ := profileHint(p, "work"); h != "" {
		t.Fatalf("reminder right after a push: %q", h)
	}
	os.WriteFile(filepath.Join(profile.DeclaredHome(cfg, "work"), ".bashrc"), []byte("two\n"), 0o644)
	h, err := profileHint(p, "work")
	if err != nil || !strings.Contains(h, "isolait profile push work") {
		t.Fatalf("no reminder after an edit: %q %v", h, err)
	}
	out, err := run(t, d, "profile", "edit", "work")
	if err != nil || !strings.Contains(out, "isolait profile push work") {
		t.Errorf("edit does not print the reminder: %v %q", err, out)
	}
	os.WriteFile(filepath.Join(profile.LiveHome(state, "work"), "notes"), []byte("x\n"), 0o644)
	if out, err = run(t, d, "profile", "pull", "work", "notes"); err != nil || !strings.Contains(out, "isolait profile push work") {
		t.Errorf("pull does not print the reminder: %v %q", err, out)
	}
	os.WriteFile(filepath.Join(cfg, "config"), []byte("hints = false\n"), 0o644)
	if out, _ = run(t, d, "profile", "edit", "work"); strings.Contains(out, "push") {
		t.Errorf("hints = false still reminds: %q", out)
	}
}

// 7.10: the word in `list` never says in sync where `status` shows a difference.
func TestHomeWordMatchesTheSummary(t *testing.T) {
	for _, st := range []string{profile.StateInSync, profile.StateBehind, profile.StateLinkSrc, profile.StateLiveOnly, profile.StateConflict,
		profile.StateRestored, profile.StateNew, profile.StateUndecl, "not comparable"} {
		rows := []profile.Row{{Path: "x", State: st}}
		if word, sum := homeWord(rows), homeSummary(rows); (word == "in sync") != (sum == "in sync") {
			t.Errorf("%s: list says %q, status says %q", st, word, sum)
		}
	}
	if w := homeWord([]profile.Row{{State: profile.StateUndecl}}); w != "live-only" {
		t.Errorf("undeclared: %q", w)
	}
}

// push-delete 1.5
func TestProfilePushDelete(t *testing.T) {
	d, base := testDeps(t)
	cfg, state := base+"/cfg", base+"/state"
	run(t, d, "profile", "create", "work")
	decl, live := profile.DeclaredHome(cfg, "work"), profile.LiveHome(state, "work")
	os.MkdirAll(decl, 0o755)
	for _, f := range []string{"a", "b"} {
		os.WriteFile(filepath.Join(decl, f), []byte(f), 0o644)
	}
	run(t, d, "profile", "push", "work", "--yes")
	os.Remove(filepath.Join(decl, "a"))
	if out, _ := run(t, d, "profile", "push", "work"); !strings.Contains(out, "`isolait profile push work --delete` removes it") {
		t.Error(out)
	}
	if out, _ := run(t, d, "profile", "push", "work", "--delete", "--prefer", "declared"); !strings.Contains(out, "`isolait profile push work --delete --prefer declared --yes` applies it") || strings.Contains(out, "removes it") {
		t.Error(out)
	}
	if _, err := os.Stat(filepath.Join(live, "a")); err != nil {
		t.Fatal("a dry run removed it")
	}
	os.WriteFile(filepath.Join(live, "a"), []byte("edited"), 0o644)
	if out, _ := run(t, d, "profile", "push", "work", "--delete"); !strings.Contains(out, "undeclared, changed") || !strings.Contains(out, "--delete --prefer declared` removes it") {
		t.Error(out)
	}
	run(t, d, "profile", "push", "work", "--delete", "--prefer", "declared", "--yes")
	if _, err := os.Stat(filepath.Join(live, "a")); err == nil {
		t.Error("still there")
	}
}
