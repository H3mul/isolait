package profile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 4.2: every row of the decision table. "" is absent; A is the content last applied, D the declared, L the live.
func TestDecideEveryRow(t *testing.T) {
	cases := []struct {
		name          string
		l, a, d       string
		link          bool
		state, action string
	}{
		{"declared new, nothing live", "", "", "D", false, StateNew, ActCreate},
		{"deleted inside the sandbox", "", "A", "D", false, StateRestored, ActCreate},
		{"in sync", "D", "A", "D", false, StateInSync, ActRecord},
		{"in sync, never applied", "D", "", "D", false, StateInSync, ActRecord},
		{"declared changed, live untouched", "A", "A", "D", false, StateBehind, ActUpdate},
		{"link source changed, live untouched", "A", "A", "D", true, StateLinkSrc, ActUpdate},
		{"live edited, declared unchanged", "X", "A", "A", false, StateLiveOnly, ActKeep},
		{"both changed", "X", "A", "D", false, StateConflict, ActConflict},
		{"both changed to the same content", "D", "A", "D", false, StateInSync, ActRecord},
		{"live exists, nothing applied yet", "X", "", "D", false, StateConflict, ActConflict},
		{"declared removed, live kept", "X", "A", "", false, StateUndecl, ActKeep},
		{"declared removed, never applied", "", "", "", false, StateUndecl, ActNone},
	}
	for _, c := range cases {
		state, action := Decide(c.l, c.a, c.d, c.link)
		if state != c.state || action != c.action {
			t.Errorf("%s: got %s/%s, want %s/%s", c.name, state, action, c.state, c.action)
		}
	}
}

// syncFixture seeds a profile (the first push) and returns what the scenarios need.
func syncFixture(t *testing.T, declared string) (decl string, srcs []Source, home, manifest string) {
	t.Helper()
	decl, srcs, home, manifest = layout(t)
	put(t, filepath.Join(decl, "home", ".bashrc"), declared, 0o644)
	if _, _, err := Sync(srcs, Policy{}, home, manifest, Options{Apply: true}); err != nil {
		t.Fatal(err)
	}
	return
}

func rowOf(t *testing.T, rows []Row, path string) Row {
	t.Helper()
	for _, r := range rows {
		if r.Path == path {
			return r
		}
	}
	t.Fatalf("no row for %s in %+v", path, rows)
	return Row{}
}

func dry(t *testing.T, srcs []Source, home, manifest string) []Row {
	t.Helper()
	rows, _, err := Sync(srcs, Policy{}, home, manifest, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// The scenarios of a copy file, one after the other, each on a freshly seeded profile.
func TestSyncCopyFileScenarios(t *testing.T) {
	t.Run("in sync", func(t *testing.T) {
		_, srcs, home, manifest := syncFixture(t, "one\n")
		if r := rowOf(t, dry(t, srcs, home, manifest), ".bashrc"); r.State != StateInSync {
			t.Errorf("%+v", r)
		}
	})
	t.Run("declared change applies silently", func(t *testing.T) {
		decl, srcs, home, manifest := syncFixture(t, "one\n")
		put(t, filepath.Join(decl, "home", ".bashrc"), "two\n", 0o644)
		if r := rowOf(t, dry(t, srcs, home, manifest), ".bashrc"); r.State != StateBehind || r.Action != ActUpdate {
			t.Fatalf("dry run: %+v", r)
		}
		if read(t, filepath.Join(home, ".bashrc")) != "one\n" {
			t.Fatal("a dry run wrote the live file")
		}
		Sync(srcs, Policy{}, home, manifest, Options{Apply: true})
		if read(t, filepath.Join(home, ".bashrc")) != "two\n" {
			t.Error("push did not update the live file")
		}
		if r := rowOf(t, dry(t, srcs, home, manifest), ".bashrc"); r.State != StateInSync {
			t.Errorf("after push: %+v", r)
		}
	})
	t.Run("live edit is kept and reported; it stays live-only until pulled", func(t *testing.T) {
		_, srcs, home, manifest := syncFixture(t, "one\n")
		put(t, filepath.Join(home, ".bashrc"), "agent edit\n", 0o644)
		Sync(srcs, Policy{}, home, manifest, Options{Apply: true})
		if read(t, filepath.Join(home, ".bashrc")) != "agent edit\n" {
			t.Error("push overwrote a live-only edit")
		}
		if r := rowOf(t, dry(t, srcs, home, manifest), ".bashrc"); r.State != StateLiveOnly {
			t.Errorf("%+v", r)
		}
	})
	t.Run("conflict is shown and kept unless preferred", func(t *testing.T) {
		decl, srcs, home, manifest := syncFixture(t, "one\n")
		put(t, filepath.Join(decl, "home", ".bashrc"), "declared\n", 0o644)
		put(t, filepath.Join(home, ".bashrc"), "live\n", 0o644)
		rows := dry(t, srcs, home, manifest)
		r := rowOf(t, rows, ".bashrc")
		if r.State != StateConflict || !strings.Contains(r.Diff, "-live") || !strings.Contains(r.Diff, "+declared") {
			t.Fatalf("conflict row: %+v", r)
		}
		Sync(srcs, Policy{}, home, manifest, Options{Apply: true})
		if read(t, filepath.Join(home, ".bashrc")) != "live\n" {
			t.Error("a conflict was overwritten without --prefer")
		}
	})
	t.Run("prefer declared wins", func(t *testing.T) {
		decl, srcs, home, manifest := syncFixture(t, "one\n")
		put(t, filepath.Join(decl, "home", ".bashrc"), "declared\n", 0o644)
		put(t, filepath.Join(home, ".bashrc"), "live\n", 0o644)
		Sync(srcs, Policy{}, home, manifest, Options{Apply: true, Prefer: "declared"})
		if read(t, filepath.Join(home, ".bashrc")) != "declared\n" {
			t.Error("--prefer declared did not apply")
		}
	})
	t.Run("prefer live keeps the live content and records it as accepted", func(t *testing.T) {
		decl, srcs, home, manifest := syncFixture(t, "one\n")
		put(t, filepath.Join(decl, "home", ".bashrc"), "declared\n", 0o644)
		put(t, filepath.Join(home, ".bashrc"), "live\n", 0o644)
		Sync(srcs, Policy{}, home, manifest, Options{Apply: true, Prefer: "live"})
		if read(t, filepath.Join(home, ".bashrc")) != "live\n" {
			t.Error("--prefer live overwrote the live file")
		}
		if r := rowOf(t, dry(t, srcs, home, manifest), ".bashrc"); r.State != StateLiveOnly {
			t.Errorf("accepted live content should read as live-only, got %+v", r)
		}
	})
	t.Run("deleted inside the sandbox is restored", func(t *testing.T) {
		_, srcs, home, manifest := syncFixture(t, "one\n")
		os.Remove(filepath.Join(home, ".bashrc"))
		if r := rowOf(t, dry(t, srcs, home, manifest), ".bashrc"); r.State != StateRestored {
			t.Fatalf("%+v", r)
		}
		Sync(srcs, Policy{}, home, manifest, Options{Apply: true})
		if read(t, filepath.Join(home, ".bashrc")) != "one\n" {
			t.Error("restore did not recreate the file")
		}
	})
}

// The same table over merge-json keys: only managed keys are compared, and the other live keys are not touched.
func TestSyncMergeKeyScenarios(t *testing.T) {
	setup := func(t *testing.T) (decl string, srcs []Source, home, manifest string) {
		t.Helper()
		decl, srcs, home, manifest = layout(t)
		put(t, filepath.Join(decl, "home", ".claude", "settings.json"), `{"model":"opus","theme":"x"}`, 0o644)
		srcs[0].Merges = []Merge{{Path: ".claude/settings.json", Keys: []string{"model"}}}
		if _, _, err := Sync(srcs, Policy{}, home, manifest, Options{Apply: true}); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Run("declared key changes, live key untouched by the agent: behind", func(t *testing.T) {
		decl, srcs, home, manifest := setup(t)
		put(t, filepath.Join(decl, "home", ".claude", "settings.json"), `{"model":"sonnet"}`, 0o644)
		put(t, filepath.Join(home, ".claude", "settings.json"), `{"model":"opus","theme":"agent"}`, 0o644)
		if r := rowOf(t, dry(t, srcs, home, manifest), ".claude/settings.json#model"); r.State != StateBehind {
			t.Fatalf("%+v", r)
		}
		Sync(srcs, Policy{}, home, manifest, Options{Apply: true})
		got := keysOf(t, filepath.Join(home, ".claude", "settings.json"))
		if got["model"] != `"sonnet"` || got["theme"] != `"agent"` {
			t.Errorf("merge push: %v", got)
		}
	})
	t.Run("live key edited: live-only, kept", func(t *testing.T) {
		_, srcs, home, manifest := setup(t)
		put(t, filepath.Join(home, ".claude", "settings.json"), `{"model":"haiku"}`, 0o644)
		Sync(srcs, Policy{}, home, manifest, Options{Apply: true})
		if got := keysOf(t, filepath.Join(home, ".claude", "settings.json")); got["model"] != `"haiku"` {
			t.Errorf("live key overwritten: %v", got)
		}
		if r := rowOf(t, dry(t, srcs, home, manifest), ".claude/settings.json#model"); r.State != StateLiveOnly {
			t.Errorf("%+v", r)
		}
	})
	t.Run("both changed: conflict", func(t *testing.T) {
		decl, srcs, home, manifest := setup(t)
		put(t, filepath.Join(decl, "home", ".claude", "settings.json"), `{"model":"sonnet"}`, 0o644)
		put(t, filepath.Join(home, ".claude", "settings.json"), `{"model":"haiku"}`, 0o644)
		if r := rowOf(t, dry(t, srcs, home, manifest), ".claude/settings.json#model"); r.State != StateConflict {
			t.Errorf("%+v", r)
		}
	})
	t.Run("deleted live key is restored", func(t *testing.T) {
		_, srcs, home, manifest := setup(t)
		put(t, filepath.Join(home, ".claude", "settings.json"), `{"theme":"x"}`, 0o644)
		if r := rowOf(t, dry(t, srcs, home, manifest), ".claude/settings.json#model"); r.State != StateRestored {
			t.Errorf("%+v", r)
		}
	})
}
