package profile

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
		{"declared removed, live edited", "X", "A", "", false, StateUndeclCh, ActKeep},
		{"declared removed, live kept", "A", "A", "", false, StateUndecl, ActKeep},
		{"gone from both", "", "A", "", false, StateUndecl, ActNone},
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

// push-delete 1.1 to 1.4
func TestSyncDelete(t *testing.T) {
	push := func(t *testing.T, srcs []Source, home, manifest string, o Options) []Row {
		t.Helper()
		o.Apply = true
		rows, _, err := Sync(srcs, Policy{}, home, manifest, o)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	there := func(path ...string) bool { _, err := os.Lstat(filepath.Join(path...)); return err == nil }
	del, force := Options{Delete: true}, Options{Delete: true, Prefer: "declared"}
	setup := func(t *testing.T) (decl string, srcs []Source, home, manifest string) {
		decl, srcs, home, manifest = layout(t)
		for _, p := range []string{".bashrc", ".app/deep/a", ".app/deep/b", ".app/c"} {
			put(t, filepath.Join(decl, "home", p), p+"\n", 0o644)
		}
		push(t, srcs, home, manifest, Options{})
		os.RemoveAll(filepath.Join(decl, "home", ".app"))
		return
	}

	t.Run("goes only with Delete, with the directories that it leaves empty", func(t *testing.T) {
		_, srcs, home, manifest := setup(t)
		put(t, filepath.Join(home, ".app/own"), "of the agent\n", 0o644)
		if push(t, srcs, home, manifest, Options{}); !there(home, ".app/deep/a") {
			t.Fatal("gone without Delete")
		}
		rows, _, _ := Sync(srcs, Policy{}, home, manifest, del)
		if r := rowOf(t, rows, ".app/c"); r.Action != ActDelete || !there(home, ".app/c") {
			t.Fatalf("dry run: %+v", r)
		}
		push(t, srcs, home, manifest, del)
		if there(home, ".app/deep") || there(home, ".app/c") || !there(home, ".app/own") || !there(home, ".bashrc") {
			t.Error("not what was declared")
		}
		if rows := dry(t, srcs, home, manifest); len(rows) != 1 {
			t.Errorf("%+v", rows)
		}
	})
	t.Run("what changed stays unless declared is preferred", func(t *testing.T) {
		_, srcs, home, manifest := setup(t)
		put(t, filepath.Join(home, ".app/c"), "edited\n", 0o644)
		os.Remove(filepath.Join(home, ".app/deep/a"))
		os.Mkdir(filepath.Join(home, ".app/deep/a"), 0o755)
		os.Remove(filepath.Join(home, ".app/deep/b"))
		syscall.Mkfifo(filepath.Join(home, ".app/deep/b"), 0o600)
		push(t, srcs, home, manifest, del)
		rows := dry(t, srcs, home, manifest)
		if r := rowOf(t, rows, ".app/c"); r.State != StateUndeclCh || !there(home, ".app/c") || rowOf(t, rows, ".app/deep/b").State != StateNotComp || !there(home, ".app/deep/b") {
			t.Fatalf("%+v", rows)
		}
		push(t, srcs, home, manifest, force)
		if there(home, ".app/c") || there(home, ".app/deep/b") || !there(home, ".app/deep/a") {
			t.Error("--prefer declared")
		}
	})
	t.Run("never through a link", func(t *testing.T) {
		_, srcs, home, manifest := setup(t)
		os.Rename(filepath.Join(home, ".app"), filepath.Join(home, "mine"))
		os.Symlink("mine", filepath.Join(home, ".app"))
		if _, _, err := Sync(srcs, Policy{}, home, manifest, Options{Apply: true, Delete: true, Prefer: "declared"}); err == nil || !there(home, "mine/c") {
			t.Errorf("removed through a link: %v", err)
		}
	})
	t.Run("gone from both is forgotten by any push", func(t *testing.T) {
		_, srcs, home, manifest := setup(t)
		os.RemoveAll(filepath.Join(home, ".app"))
		if rows := push(t, srcs, home, manifest, Options{}); len(rows) != 1 {
			t.Errorf("%+v", rows)
		}
		put(t, filepath.Join(home, ".app/c"), ".app/c\n", 0o644) // by the agent, anew
		if push(t, srcs, home, manifest, force); !there(home, ".app/c") {
			t.Error("a file that is no longer known was removed")
		}
	})
	t.Run("keys", func(t *testing.T) {
		decl, srcs, home, manifest := layout(t)
		live := filepath.Join(home, "s.json")
		put(t, filepath.Join(decl, "home/s.json"), `{"a":1,"b":2,"c":3}`, 0o644)
		put(t, filepath.Join(decl, "home/x"), "x", 0o644)
		srcs[0].Merges = []Merge{{Path: "s.json", Keys: []string{"a", "b", "c"}}}
		push(t, srcs, home, manifest, Options{})
		put(t, live, `{"a":1,"b":9,"c":3,"own":4}`, 0o644)
		put(t, filepath.Join(decl, "home/s.json"), `{"c":3}`, 0o644)
		if rows := push(t, srcs, home, manifest, del); rowOf(t, rows, "s.json#b").State != StateUndeclCh {
			t.Errorf("%+v", rows)
		}
		if s := read(t, live); strings.Contains(s, `"a"`) || !strings.Contains(s, `"b": 9`) || !strings.Contains(s, `"c"`) || !strings.Contains(s, `"own"`) {
			t.Error(s)
		}
		srcs[0].Merges = nil // the whole entry goes
		os.Remove(filepath.Join(decl, "home/s.json"))
		if rows := dry(t, srcs, home, manifest); rowOf(t, rows, "s.json#c").State != StateUndecl {
			t.Errorf("%+v", rows)
		}
		push(t, srcs, home, manifest, force)
		if s := read(t, live); strings.Contains(s, `"b"`) || strings.Contains(s, `"c"`) || !strings.Contains(s, `"own"`) {
			t.Error(s)
		}
		if rows := dry(t, srcs, home, manifest); len(rows) != 1 {
			t.Errorf("%+v", rows)
		}
	})
	t.Run("refused when a linked home of the chain is empty", func(t *testing.T) {
		decl, srcs, home, manifest := setup(t)
		base := filepath.Join(filepath.Dir(decl), "base")
		drive := filepath.Join(t.TempDir(), "drive")
		put(t, filepath.Join(drive, "inherited"), "x", 0o644)
		os.MkdirAll(base, 0o755)
		os.Symlink(drive, filepath.Join(base, "home"))
		srcs = append([]Source{{Dir: base}}, srcs...)
		push(t, srcs, home, manifest, del)
		os.Remove(filepath.Join(drive, "inherited")) // not mounted
		if _, _, err := Sync(srcs, Policy{}, home, manifest, force); err == nil || !there(home, "inherited") {
			t.Errorf("%v", err)
		}
	})
	t.Run("refused when nothing at all is declared", func(t *testing.T) {
		decl, srcs, home, manifest := setup(t)
		os.RemoveAll(filepath.Join(decl, "home"))
		if _, _, err := Sync(srcs, Policy{}, home, manifest, Options{Apply: true, Delete: true}); err == nil || !there(home, ".bashrc") {
			t.Error(err)
		}
	})
}
