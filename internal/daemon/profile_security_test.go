//go:build security

package daemon

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/session"
)

// runProfileAgent runs argv as the agent of a detached session in profile name. The agent is a one-shot command,
// so the session ends with it and whatever it wrote stays in the profile's live home.
func runProfileAgent(t *testing.T, e env, name string, argv ...string) {
	t.Helper()
	spec := e.spec(t, "sh")
	spec.Profile = name
	spec.Agent = argv
	if err := Launch(spec, os.Args[0]); err != nil {
		t.Skipf("cannot launch here: %v", err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(session.Dir(e.base, spec.ID)); os.IsNotExist(err) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("session of %v did not end with its agent", argv)
}

func readOrEmpty(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

// 1.2: the same command in two profiles gets two separate homes, and two commands in one profile share one home.
func TestProfilesHaveSeparateHomesAndAreSharedByCommands(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"work", "personal"} {
		os.MkdirAll(profile.DeclaredDir(e.cfg, p), 0o755)
	}
	runProfileAgent(t, e, "work", "sh", "-c", `echo work > "$HOME/who"`)
	runProfileAgent(t, e, "personal", "sh", "-c", `echo personal > "$HOME/who"`)
	if got := readOrEmpty(filepath.Join(profile.LiveHome(e.state, "work"), "who")); got != "work\n" {
		t.Errorf("work home: %q", got)
	}
	if got := readOrEmpty(filepath.Join(profile.LiveHome(e.state, "personal"), "who")); got != "personal\n" {
		t.Errorf("personal home: %q", got)
	}
	runProfileAgent(t, e, "work", "sh", "-c", `echo second-command >> "$HOME/who"`)
	runProfileAgent(t, e, "work", "bash", "-c", `echo third-command >> "$HOME/who"`)
	got := readOrEmpty(filepath.Join(profile.LiveHome(e.state, "work"), "who"))
	if !strings.Contains(got, "second-command") || !strings.Contains(got, "third-command") {
		t.Errorf("two commands did not share the work home: %q", got)
	}
	if strings.Contains(readOrEmpty(filepath.Join(profile.LiveHome(e.state, "personal"), "who")), "command") {
		t.Error("the personal home saw the work profile's commands")
	}
}

// 2.3: the home of a session shows the declared files of its profile; a later edit of the declared part does not
// reach the seeded live home.
func TestSessionHomeShowsTheSeededDeclaredFiles(t *testing.T) {
	e := newEnv(t)
	decl := profile.DeclaredHome(e.cfg, profile.Default)
	if err := os.MkdirAll(filepath.Join(decl, ".config", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(decl, ".config", "app", "settings"), []byte("declared\n"), 0o644)
	runProfileAgent(t, e, profile.Default, "sh", "-c", `cat "$HOME/.config/app/settings" > "$HOME/seen"`)
	live := profile.LiveHome(e.state, profile.Default)
	if got := readOrEmpty(filepath.Join(live, "seen")); got != "declared\n" {
		t.Fatalf("the session did not see the declared file: %q", got)
	}
	os.WriteFile(filepath.Join(decl, ".config", "app", "settings"), []byte("edited later\n"), 0o644)
	runProfileAgent(t, e, profile.Default, "sh", "-c", `cat "$HOME/.config/app/settings" > "$HOME/seen2"`)
	if got := readOrEmpty(filepath.Join(live, "seen2")); got != "declared\n" {
		t.Errorf("a seeded home was re-read from the declared part: %q", got)
	}
}

// 3.1: a linked host file reaches the sandbox as a regular copy the agent can edit; the host file is untouched.
func TestLinkedFileIsACopyTheAgentCanEdit(t *testing.T) {
	e := newEnv(t)
	hostDir := filepath.Join(filepath.Dir(e.base), "dotfiles")
	os.MkdirAll(hostDir, 0o755)
	host := filepath.Join(hostDir, "gitconfig")
	os.WriteFile(host, []byte("[user]\n"), 0o644)
	decl := profile.DeclaredHome(e.cfg, profile.Default)
	os.MkdirAll(decl, 0o755)
	if err := os.Symlink(host, filepath.Join(decl, ".gitconfig")); err != nil {
		t.Fatal(err)
	}
	runProfileAgent(t, e, profile.Default, "sh", "-c", `test -L "$HOME/.gitconfig" && echo symlink > "$HOME/kind" || echo regular > "$HOME/kind"; echo edited >> "$HOME/.gitconfig"`)
	live := filepath.Join(profile.LiveHome(e.state, profile.Default), ".gitconfig")
	if fi, err := os.Lstat(live); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the seeded file is not a regular file: %v %v", fi, err)
	}
	if got := readOrEmpty(filepath.Join(profile.LiveHome(e.state, profile.Default), "kind")); got != "regular\n" {
		t.Errorf("agent sees %q", got)
	}
	if got := readOrEmpty(live); got != "[user]\nedited\n" {
		t.Errorf("the copy did not take the agent's edit: %q", got)
	}
	if got := readOrEmpty(host); got != "[user]\n" {
		t.Errorf("the host file changed: %q", got)
	}
}

// 3.1: a credential link refuses the start, naming the link and the allow key.
func TestCredentialLinkRefusesTheStart(t *testing.T) {
	e := newEnv(t)
	hh := filepath.Join(filepath.Dir(e.base), "home")
	os.MkdirAll(filepath.Join(hh, ".ssh"), 0o700)
	decl := profile.DeclaredHome(e.cfg, profile.Default)
	os.MkdirAll(decl, 0o755)
	os.Symlink(filepath.Join(hh, ".ssh"), filepath.Join(decl, ".ssh"))
	spec := e.spec(t, "sh")
	spec.HostHome = hh
	spec.Agent = []string{"sh", "-c", "true"}
	err := Launch(spec, os.Args[0])
	if err == nil || !strings.Contains(err.Error(), "credential") || !strings.Contains(err.Error(), "allow_sensitive_link") {
		t.Fatalf("credential link not refused by name: %v", err)
	}
}

// 3.1: a declared tree made only of symlinks (chezmoi-style, relative and absolute) seeds real content.
func TestSymlinkOnlyTreeSeedsRealContent(t *testing.T) {
	e := newEnv(t)
	dots := filepath.Join(filepath.Dir(e.base), "chezmoi-source")
	os.MkdirAll(dots, 0o755)
	os.WriteFile(filepath.Join(dots, "bashrc"), []byte("alias ll='ls -l'\n"), 0o644)
	decl := profile.DeclaredHome(e.cfg, profile.Default)
	os.MkdirAll(decl, 0o755)
	os.Symlink(filepath.Join(dots, "bashrc"), filepath.Join(decl, ".bashrc"))
	rel, _ := filepath.Rel(decl, filepath.Join(dots, "bashrc"))
	os.Symlink(rel, filepath.Join(decl, ".bashrc2"))
	runProfileAgent(t, e, profile.Default, "sh", "-c", `cat "$HOME/.bashrc" "$HOME/.bashrc2" > "$HOME/seen"`)
	want := "alias ll='ls -l'\nalias ll='ls -l'\n"
	if got := readOrEmpty(filepath.Join(profile.LiveHome(e.state, profile.Default), "seen")); got != want {
		t.Errorf("symlink-only tree: %q", got)
	}
}

// 5.1: an ephemeral session is seeded from the declared part, its agent writes a login into the home, and when the
// session ends nothing under the state directory changed and the runtime directory is gone.
func TestEphemeralSessionLeavesNoTraceOnTheState(t *testing.T) {
	e := newEnv(t)
	decl := profile.DeclaredHome(e.cfg, profile.Default)
	if err := os.MkdirAll(decl, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(decl, "hello"), []byte("declared\n"), 0o644)
	before := stateSnapshot(t, e.state)

	spec := e.spec(t, "sh")
	spec.Ephemeral = true
	spec.Agent = []string{"sh", "-c", `cat "$HOME/hello" > "$PWD/seen"; echo login > "$HOME/.claude.json"`}
	if err := Launch(spec, os.Args[0]); err != nil {
		t.Skipf("cannot launch here: %v", err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(session.Dir(e.base, spec.ID)); os.IsNotExist(err) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := readOrEmpty(filepath.Join(e.work, "seen")); got != "declared\n" {
		t.Errorf("the ephemeral home was not seeded from the declared part: %q", got)
	}
	if _, err := os.Stat(session.Dir(e.base, spec.ID)); !os.IsNotExist(err) {
		t.Error("the ephemeral session's runtime directory (with its home) survived the session")
	}
	after := stateSnapshot(t, e.state)
	if len(before) != len(after) {
		t.Errorf("the state directory changed: %d paths before, %d after", len(before), len(after))
	}
	for k, v := range before {
		if after[k] != v {
			t.Errorf("state path %s changed", k)
		}
	}
}

// stateSnapshot maps every path under dir to its size and mtime (empty when dir does not exist).
func stateSnapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(dir, func(p string, de fs.DirEntry, err error) error {
		if err == nil {
			if fi, ierr := de.Info(); ierr == nil {
				out[p] = fi.ModTime().String() + " " + strconv.FormatInt(fi.Size(), 10)
			}
		}
		return nil
	})
	return out
}

// home-profiles 7.1: a credential file inside a linked directory refuses the start, naming the file.
func TestCredentialInsideALinkedDirectoryRefusesTheStart(t *testing.T) {
	e := newEnv(t)
	hh := filepath.Join(filepath.Dir(e.base), "home")
	os.MkdirAll(filepath.Join(hh, ".docker"), 0o700)
	os.WriteFile(filepath.Join(hh, ".docker", "config.json"), []byte("{}"), 0o600)
	decl := profile.DeclaredHome(e.cfg, profile.Default)
	os.MkdirAll(decl, 0o755)
	os.Symlink(filepath.Join(hh, ".docker"), filepath.Join(decl, ".docker"))
	spec := e.spec(t, "sh")
	spec.HostHome = hh
	spec.Agent = []string{"sh", "-c", "true"}
	if err := Launch(spec, os.Args[0]); err == nil || !strings.Contains(err.Error(), ".docker/config.json") {
		t.Fatalf("the credential file was not refused by name: %v", err)
	}
}
