package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/profile"
)

// snapshot records every path below dir with its size and mtime: a before and after view of what a command wrote.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(dir, func(p string, de fs.DirEntry, err error) error {
		if err == nil {
			fi, _ := de.Info()
			if fi != nil {
				out[p] = fi.ModTime().String() + " " + string(rune('0'+fi.Size()%10))
			}
		}
		return nil
	})
	return out
}

// 4.8: status and list show the profile's divergence, one classification each; neither writes anything.
func TestHomeStateInStatusAndList(t *testing.T) {
	d, base := testDeps(t)
	cfg, state := base+"/cfg", base+"/state"
	run(t, d, "profile", "create", "work")
	decl := profile.DeclaredHome(cfg, "work")
	host := filepath.Join(t.TempDir(), "gitconfig") // outside isolait's own directories
	os.WriteFile(host, []byte("[user]\n"), 0o644)
	os.WriteFile(filepath.Join(decl, ".bashrc"), []byte("one\n"), 0o644)
	os.Symlink(host, filepath.Join(decl, ".gitconfig"))
	if _, err := run(t, d, "profile", "push", "work", "--yes"); err != nil {
		t.Fatal(err)
	}
	id := fakeSession(t, base, "/work/p") // a session that runs the work profile
	live := profile.LiveHome(state, "work")

	check := func(label, wantStatus, wantList string) {
		t.Helper()
		before := snapshot(t, filepath.Join(state, "profiles"))
		out, err := run(t, d, "status", id)
		if err != nil || !strings.Contains(out, "home vs profile  "+wantStatus) {
			t.Errorf("%s: status %v:\n%s", label, err, out)
		}
		out, err = run(t, d, "list")
		if err != nil || !strings.Contains(out, "work ("+wantList+")") {
			t.Errorf("%s: list %v:\n%s", label, err, out)
		}
		after := snapshot(t, filepath.Join(state, "profiles"))
		if len(before) != len(after) {
			t.Errorf("%s: status or list changed the profile's files", label)
		}
		for k, v := range before {
			if after[k] != v {
				t.Errorf("%s: %s changed", label, k)
			}
		}
	}

	check("in sync", "in sync", "in sync")

	os.WriteFile(filepath.Join(live, ".bashrc"), []byte("agent\n"), 0o644)
	check("live-only", "1 live-only", "live-only")

	later := time.Now().Add(time.Hour)
	os.WriteFile(filepath.Join(decl, ".bashrc"), []byte("declared-new\n"), 0o644)
	os.Chtimes(filepath.Join(decl, ".bashrc"), later, later)
	check("conflict", "1 conflict", "conflict")

	run(t, d, "profile", "push", "work", "--yes", "--prefer", "declared")
	check("resolved", "in sync", "in sync")

	os.WriteFile(host, []byte("[user]\nemail = x\n"), 0o644)
	later2 := time.Now().Add(2 * time.Hour)
	os.Chtimes(host, later2, later2)
	check("link source changed", "1 link source changed", "behind")

	run(t, d, "profile", "push", "work", "--yes")
	os.WriteFile(filepath.Join(decl, ".bashrc"), []byte("newer\n"), 0o644)
	later3 := time.Now().Add(3 * time.Hour)
	os.Chtimes(filepath.Join(decl, ".bashrc"), later3, later3)
	check("behind", "1 behind (declared changed)", "behind")
}
