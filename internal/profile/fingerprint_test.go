package profile

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 4.7: the fingerprint sees an edit of a declared file and a touch of a link target, and nothing when nothing changed.
func TestReminderFingerprintSeesDeclaredChanges(t *testing.T) {
	decl, srcs, home, manifest := syncFixture(t, "one\n")
	stale := func() bool {
		t.Helper()
		s, err := OutOfDate(manifest, srcs)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if stale() {
		t.Fatal("a freshly pushed profile is out of date")
	}

	// a declared file edited: the same size, a new mtime, must still count
	path := filepath.Join(decl, "home", ".bashrc")
	later := time.Now().Add(time.Hour)
	os.Chtimes(path, later, later)
	if !stale() {
		t.Error("an edited declared file is not noticed")
	}
	if _, _, err := Sync(srcs, Policy{}, home, manifest, Options{Apply: true}); err != nil {
		t.Fatal(err)
	}
	if stale() {
		t.Error("push did not clear the reminder")
	}

	// a link target touched on the host
	host := filepath.Join(t.TempDir(), "gitconfig")
	os.WriteFile(host, []byte("[user]\n"), 0o644)
	srcs[0].Links = []Link{{Src: host, Dst: ".gitconfig"}}
	if _, _, err := Sync(srcs, Policy{}, home, manifest, Options{Apply: true}); err != nil {
		t.Fatal(err)
	}
	if stale() {
		t.Fatal("setup: a pushed link is out of date")
	}
	touch := time.Now().Add(2 * time.Hour)
	os.Chtimes(host, touch, touch)
	if !stale() {
		t.Error("a touched link target is not noticed")
	}
}

// Reading the declared part again without changes is quiet: the fingerprint is stable.
func TestReminderIsQuietWhenNothingChanged(t *testing.T) {
	_, srcs, _, manifest := syncFixture(t, "one\n")
	for i := 0; i < 3; i++ {
		if s, _ := OutOfDate(manifest, srcs); s {
			t.Fatalf("pass %d: reminder without a change", i)
		}
	}
	// a profile that was never seeded has nothing to push, so no reminder either
	if s, _ := OutOfDate(filepath.Join(t.TempDir(), "absent.json"), srcs); s {
		t.Error("an unseeded profile reminded")
	}
}
