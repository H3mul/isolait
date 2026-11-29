//go:build security

package daemon

import (
	"os"
	"path/filepath"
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
