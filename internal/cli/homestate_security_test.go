//go:build security

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/profile"
)

// 4.8 through the real binary: every classification shows in `status` and `list`, and a status that is read does not
// change the profile's files.
func TestHomeClassificationThroughTheBinary(t *testing.T) {
	e := newE2E(t)
	cfg := filepath.Join(filepath.Dir(e.proj), "cfg", "isolait")
	state := filepath.Join(filepath.Dir(e.proj), "state", "isolait")
	mustPlain := func(args ...string) string {
		t.Helper()
		out, err := e.plain(args...)
		if err != nil {
			t.Fatalf("isolait %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	mustPlain("profile", "create", "work")
	decl := profile.DeclaredHome(cfg, "work")
	live := profile.LiveHome(state, "work")
	host := filepath.Join(t.TempDir(), "gitconfig") // outside isolait's own directories
	os.WriteFile(host, []byte("[user]\n"), 0o644)
	os.WriteFile(filepath.Join(decl, ".bashrc"), []byte("one\n"), 0o644)
	os.Symlink(host, filepath.Join(decl, ".gitconfig"))
	mustPlain("profile", "push", "work", "--yes")
	sid := sidRe.FindString(mustPlain("start", "-d", "--profile", "work", "sleep", "300"))
	if sid == "" {
		t.Fatal("no session id")
	}
	later := time.Now().Add(time.Hour)
	write := func(path, body string, when time.Time) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if !when.IsZero() {
			os.Chtimes(path, when, when)
		}
	}
	check := func(label, status, word string) {
		t.Helper()
		before, _ := os.ReadFile(filepath.Join(live, ".bashrc"))
		st := mustPlain("status", sid)
		if !strings.Contains(st, "home vs profile  "+status) {
			t.Errorf("%s: status:\n%s", label, st)
		}
		if ls := mustPlain("list"); !strings.Contains(ls, "work ("+word+")") {
			t.Errorf("%s: list:\n%s", label, ls)
		}
		if after, _ := os.ReadFile(filepath.Join(live, ".bashrc")); string(after) != string(before) {
			t.Errorf("%s: status changed the live home", label)
		}
	}
	check("in sync", "in sync", "in sync")

	write(filepath.Join(live, ".bashrc"), "agent\n", time.Time{})
	check("live-only", "1 live-only", "live-only")

	write(filepath.Join(decl, ".bashrc"), "declared\n", later)
	check("conflict", "1 conflict", "conflict")

	mustPlain("profile", "push", "work", "--yes", "--prefer", "declared")
	check("resolved", "in sync", "in sync")

	write(host, "[user]\nemail = x\n", time.Now().Add(2*time.Hour))
	check("link source changed", "1 link source changed", "behind")

	mustPlain("profile", "push", "work", "--yes")
	write(filepath.Join(decl, ".bashrc"), "newer\n", time.Now().Add(3*time.Hour))
	check("behind", "1 behind (declared changed)", "behind")
}
