//go:build security

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/profile"
)

// 4.4 on the real binary and kernel: a reset is refused while a session runs the profile; after the session stops
// the reset rebuilds the home from the declared part and the kept login survives.
func TestResetRefusedWhileRunningThenKeepsPaths(t *testing.T) {
	e := newE2E(t)
	cfg := filepath.Join(filepath.Dir(e.proj), "cfg", "isolait") // XDG_CONFIG_HOME/isolait
	state := filepath.Join(filepath.Dir(e.proj), "state", "isolait")
	if out, err := e.plain("profile", "create", "work"); err != nil {
		t.Fatalf("create: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(profile.DeclaredHome(cfg, "work"), ".bashrc"), []byte("declared\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := e.plain("start", "-d", "--profile", "work", "sleep", "300")
	sid := sidRe.FindString(out)
	if err != nil || sid == "" {
		t.Fatalf("start: %v\n%s", err, out)
	}
	live := profile.LiveHome(state, "work")
	if err := os.WriteFile(filepath.Join(live, ".claude.json"), []byte("login\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err = e.plain("profile", "reset", "work", "--yes")
	if err == nil || !strings.Contains(out, "in use") {
		t.Fatalf("reset while a session runs: %v\n%s", err, out)
	}
	if b, err := os.ReadFile(filepath.Join(live, ".claude.json")); string(b) != "login\n" {
		t.Fatalf("a refused reset changed the live home: %q %v\n%s", b, err, out)
	}

	if out, err := e.plain("stop", sid); err != nil {
		t.Fatalf("stop: %v\n%s", err, out)
	}
	e.waitNoSessions()
	if out, err := e.plain("profile", "reset", "work", "--keep", ".claude.json", "--yes"); err != nil {
		t.Fatalf("reset after stop: %v\n%s", err, out)
	}
	if b, _ := os.ReadFile(filepath.Join(live, ".claude.json")); string(b) != "login\n" {
		t.Errorf("kept login lost: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(live, ".bashrc")); string(b) != "declared\n" {
		t.Errorf("the home was not reseeded from the declared part: %q", b)
	}
}

// 5.1 through the real binary: `start --ephemeral` creates nothing under the state directory, and stopping the
// session leaves nothing listed.
func TestEphemeralStartThroughTheBinary(t *testing.T) {
	e := newE2E(t)
	state := filepath.Join(filepath.Dir(e.proj), "state", "isolait")
	if out, err := e.plain("profile", "create", "work"); err != nil {
		t.Fatalf("create: %v\n%s", err, out)
	}
	out, err := e.plain("start", "-d", "--ephemeral", "--profile", "work", "sleep", "300")
	sid := sidRe.FindString(out)
	if err != nil || sid == "" {
		t.Fatalf("start: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(state, "profiles", "work")); !os.IsNotExist(err) {
		t.Errorf("an ephemeral start created the persistent live home: %v", err)
	}
	if out, _ := e.plain("status", sid); !strings.Contains(out, "(ephemeral)") {
		t.Errorf("status does not say the session is ephemeral:\n%s", out)
	}
	if out, err := e.plain("stop", sid); err != nil {
		t.Fatalf("stop: %v\n%s", err, out)
	}
	if out, _ := e.plain("list"); strings.Contains(out, sid) {
		t.Errorf("stopped session still listed:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(state, "profiles", "work")); !os.IsNotExist(err) {
		t.Errorf("stopping the ephemeral session created state: %v", err)
	}
	rt := filepath.Join(filepath.Dir(e.proj), "rt", "isolait", sid) // the ephemeral home lives in here
	if _, err := os.Stat(rt); !os.IsNotExist(err) {
		t.Errorf("the ephemeral session's runtime directory survived stop: %v", err)
	}
}

// 4.7: start prints the reminder to push to the caller, before the session, and never inside the agent's terminal.
func TestReminderAtStartStaysOutOfTheAgentsTerminal(t *testing.T) {
	e := newE2E(t)
	declared := filepath.Join(profile.DeclaredHome(filepath.Join(filepath.Dir(e.proj), "cfg", "isolait"), "work"), ".bashrc")
	for _, args := range [][]string{{"profile", "create", "work"}, {"profile", "push", "work", "--yes"}} {
		if out, err := e.plain(args...); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(declared, []byte("edited\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := e.onPTY("start", "--profile", "work", "sh", "-c", "echo FIRST-LINE; cat")
	p.waitFor("FIRST-LINE")
	before, inside, ok := strings.Cut(p.shown.String(), "\x1b[?2004h") // written when the session takes the terminal over
	if !ok || strings.Count(before, "isolait profile push work") != 1 || strings.Contains(inside, "profile push") {
		t.Errorf("want the reminder once, before the session's terminal starts:\n%q", p.shown.String())
	}
}
