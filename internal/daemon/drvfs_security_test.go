//go:build security

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 1.4: on a Windows drive names ignore case, so another spelling gets around the guard (seen 2026-12-25 on WSL2, 9p),
// and the start says so. Run by hand: ISOLAIT_TEST_DRVFS=/mnt/c/some/scratch/dir
func TestGuardOnAWindowsDrive(t *testing.T) {
	base := os.Getenv("ISOLAIT_TEST_DRVFS")
	if base == "" {
		t.Skip("ISOLAIT_TEST_DRVFS names no directory")
	}
	dir, err := os.MkdirTemp(base, "isolait-guard")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	work := filepath.Join(dir, "proj")
	guardRepo(t, work)
	e, spec, run := hotSession(t, func(s *Spec) { s.Workdir = work })
	st, err := Query(e.base, spec.ID)
	if err != nil || !strings.Contains(strings.Join(st.Warnings, "\n"), "ignores case") {
		t.Errorf("the start does not say that the drive ignores case: %q %v", st.Warnings, err)
	}
	out := run(`try() { (echo '#x' >> "$2") 2>/dev/null && echo $1=open || echo $1=refused; }
		try exact .git/config; try file .git/CONFIG; try dir .GIT/config`)
	heldDir := filepath.Join(dir, "held")
	heldRepo(t, heldDir)
	h, _ := hold(t, e, heldDir)
	mi, err := AddMount(e.base, spec.ID, heldDir, "held", false, h)
	if err != nil || !strings.Contains(strings.Join(mi.Notes, "\n"), "ignores case") {
		t.Errorf("%+v %v", mi, err)
	}
	seen := run("echo agent > /workspaces/held/node_modules/a.js; echo a=$(cat /workspaces/held/node_modules/a.js); echo other > /workspaces/held/NODE_MODULES/b.js")
	if b, _ := os.ReadFile(filepath.Join(heldDir, "node_modules/a.js")); line(seen, "a") != "agent" || string(b) != "host\n" {
		t.Errorf("held folder: %s, host %q", seen, b)
	}
	b, _ := os.ReadFile(filepath.Join(heldDir, "node_modules/b.js"))
	t.Logf("a write to NODE_MODULES/b.js: host has %q", b)
	if line(out, "exact") != "refused" {
		t.Errorf("the usual spelling is not guarded:\n%s", out)
	}
	if line(out, "file") == "refused" && line(out, "dir") == "refused" {
		t.Error("other spelling is refused now: drop the warning and the limit in the README")
	}
}
