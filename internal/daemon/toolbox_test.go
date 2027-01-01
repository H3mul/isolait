package daemon

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/H3mul/isolait/internal/plan"
)

// docker-tool 2.1: only a toolbox with an engine of its own has the weaker rules.
func TestOwnEngine(t *testing.T) {
	for _, c := range []struct {
		t    *Toolbox
		want bool
	}{{nil, false}, {&Toolbox{}, false}, {&Toolbox{Engine: &Engine{Socket: "/run/docker.sock"}}, false}, {&Toolbox{Engine: &Engine{}}, true}} {
		if c.t.ownEngine() != c.want {
			t.Errorf("%+v", c.t)
		}
	}
}

// docker-tool 2.6: projects are also at their host paths, but not one in another nor in a folder of the system.
func TestLinksToTheHostsPaths(t *testing.T) {
	e := &Engine{Socket: "/run/docker.sock", Dirs: map[string]string{"/workspaces/a": "/home/me/a", "/workspaces/b": "/home/me/a/b", "/workspaces/c": "/home/me/ab", "/workspaces/d": "/usr/src/d", "/workspaces/e": "/workspaces/e"}}
	if got := e.links(); !slices.Equal(got, []string{"/workspaces/a", "/workspaces/c"}) {
		t.Errorf("%q", got)
	}
	var p plan.Plan
	if err := (&Toolbox{Engine: e}).addTo(&p); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.Entries(), plan.Entry{Kind: plan.Symlink, Src: "/workspaces/a", Dst: "/home/me/a"}) || !slices.Contains(p.Entries(), plan.Entry{Kind: plan.RoBind, Src: "/run/docker.sock", Dst: dockerSocketAt}) {
		t.Errorf("%+v", p.Entries())
	}
}

func TestLastLine(t *testing.T) {
	f := filepath.Join(t.TempDir(), "log")
	os.WriteFile(f, []byte("time=1 starting\nError: no runc\n\n"), 0o600)
	if got := lastLine(f); got != "Error: no runc" {
		t.Errorf("%q", got)
	}
	if got := lastLine(f + "x"); got != "" {
		t.Errorf("%q", got)
	}
}
