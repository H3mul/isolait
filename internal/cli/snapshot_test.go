package cli

import (
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/config"
)

func gitProject(t *testing.T, dir string) {
	t.Helper()
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("one\n"), 0o644)
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "."}, {"commit", "-qm", "first"}} {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

// A project whose own config is broken does not undo what the user set for all.
func TestSnapshotSettingsOfABrokenProject(t *testing.T) {
	root := t.TempDir()
	p := config.Paths{GlobalDir: filepath.Join(root, "cfg"), StateDir: filepath.Join(root, "state")}
	os.MkdirAll(p.GlobalDir, 0o755)
	os.WriteFile(filepath.Join(p.GlobalDir, "config"), []byte("snapshots = \"off\"\n"), 0o644)
	file, real, err := config.PolicyPath(p.GlobalDir, root)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(file), 0o755)
	os.WriteFile(file, []byte("path = \""+real+"\"\nnonsense = 1\n"), 0o644)
	if c := snapshotSettings(p, root); c.Snapshots != "off" {
		t.Errorf("snapshots = %q", c.Snapshots)
	}
}

// workspace-snapshots 1.2, 1.3: when a project is saved, and what a start says about it.
func TestSnapshotAtStart(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "api")
	gitProject(t, dir)
	p := config.Paths{GlobalDir: filepath.Join(root, "cfg"), StateDir: filepath.Join(root, "state")}
	save := func(set func(*config.Config)) string {
		c := config.Defaults()
		set(&c)
		var out []string
		saveSnapshot(p, dir, c, func(s string) { out = append(out, s) })
		return strings.Join(out, "\n")
	}
	kept := func() int {
		t.Helper()
		s, err := snapshotStore(p, dir)
		if err != nil {
			t.Fatal(err)
		}
		l, err := s.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}
	want := func(out string, n int, parts ...string) {
		t.Helper()
		for _, x := range parts {
			if !strings.Contains(out, x) {
				t.Errorf("want %q in: %s", x, out)
			}
		}
		if kept() != n {
			t.Errorf("%d snapshots, want %d: %s", kept(), n, out)
		}
	}
	small := func(c *config.Config) { c.SnapshotsAutoLimit = "4K" }
	auto := func(*config.Config) {}

	junk := make([]byte, 64<<10)
	rand.Read(junk)
	os.WriteFile(filepath.Join(dir, "untracked"), junk, 0o644)
	small32 := func(c *config.Config) { c.SnapshotsAutoLimit = "32K" }
	gitDir := filepath.Join(dir, ".git/objects/pack")
	if out := save(func(c *config.Config) { c.Snapshots = "off" }); out != "" || kept() != 0 {
		t.Errorf("off: %d %q", kept(), out)
	}
	want(save(small32), 1, "for the first time", "Ctrl-C", "workspace forget", `snapshots = "off"`, "no remote has") // the untracked file does not count
	os.WriteFile(filepath.Join(gitDir, "pack-x.pack"), junk, 0o644)
	want(save(small), 1, "(64K)", "limit of 4K", "no way back", `snapshots = "on"`, "workspace edit")
	os.Remove(filepath.Join(gitDir, "pack-x.pack"))

	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("two\n"), 0o644)
	if out := save(func(c *config.Config) { small(c); c.Snapshots, c.SnapshotsAutoLimit = "on", "1K" }); out != "" || kept() != 2 {
		t.Errorf("a small later one is not silent, or `on` does not save: %d %q", kept(), out)
	}
	snapshotGrowth = 32 << 10
	defer func() { snapshotGrowth = 100 << 20 }()
	rand.Read(junk)
	os.WriteFile(filepath.Join(dir, "dump.bin"), junk, 0o644)
	want(save(auto), 3, "grew by", "dump.bin")

	// a failure warns; nothing stops
	bin := filepath.Join(root, "bin")
	os.Mkdir(bin, 0o755)
	os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\nsleep 20\n"), 0o755)
	path := os.Getenv("PATH")
	t.Setenv("PATH", bin+":"+path)
	defer func(f, l time.Duration) { snapshotFirst, snapshotLater = f, l }(snapshotFirst, snapshotLater)
	snapshotFirst, snapshotLater = 200*time.Millisecond, 200*time.Millisecond
	other := filepath.Join(root, "other")
	t.Setenv("PATH", path)
	gitProject(t, other)
	t.Setenv("PATH", bin+":"+path)
	dir = other
	begin := time.Now()
	out := save(auto)
	if !strings.Contains(out, "took too long") || !strings.Contains(out, "no way back") || time.Since(begin) > 5*time.Second {
		t.Errorf("after %v: %s", time.Since(begin), out)
	}
	t.Setenv("PATH", path)
	p.StateDir = filepath.Join(root, "bin/git") // not a directory
	if out := save(auto); !strings.Contains(out, "no way back") {
		t.Errorf("a directory that cannot be written: %q", out)
	}
	plain := filepath.Join(root, "plain")
	os.Mkdir(plain, 0o755)
	dir = plain
	if out := save(auto); out != "" {
		t.Errorf("without git: %q", out)
	}
}
