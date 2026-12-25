//go:build security

package daemon

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/trust"
)

// The round trip on the real kernel: a learn-mode session records what a client resolves and connects to; the
// suggestion, pasted into a profile and loaded the way a start loads it, lets the same client work at level tool, and
// a host the suggestion does not name is refused. The recording lives in memory only: nothing on disk holds it.
func TestLearnRoundTrip(t *testing.T) {
	e, spec, run := netSessionAt(t, config.EgressConfig{Level: "internet", Learn: true})
	run(`getent hosts api.test >/dev/null; exec 3<>/dev/tcp/` + fixtureIP + `/80 && { echo ping >&3; read -t 5 reply <&3; echo tcp=$reply; }; exec 3>&-`)

	var recs []netd.Learned
	eventually(t, "the recording of the name and the connect", func() bool { // bytes are added once the connection has ended
		var err error
		if recs, err = LearnLog(e.base, spec.ID); err != nil {
			t.Fatal(err)
		}
		var sawName, sawConnect bool
		for _, r := range recs {
			switch {
			case r.Kind == "dns" && r.What == "api.test" && len(r.Addrs) == 1 && r.Addrs[0] == fixtureIP:
				sawName = true
			case r.Kind == "connect" && r.Name == "api.test" && r.BytesOut > 0 && r.BytesIn > 0:
				sawConnect = true
			}
		}
		return sawName && sawConnect
	})

	cat, err := config.LoadCatalog(config.Paths{GlobalDir: e.cfg})
	if err != nil {
		t.Fatal(err)
	}
	text := netd.Suggest(recs, cat, "tool", spec.ID)
	if !strings.Contains(text, `egress_allow = ["api.test"]`) {
		t.Fatalf("the suggestion does not name the host:\n%s", text)
	}
	profDir := filepath.Join(e.cfg, "profiles", "learned")
	if err := os.MkdirAll(profDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profDir, "profile.toml"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	name := "learned"
	res, err := config.Load(config.Paths{GlobalDir: e.cfg, StateDir: e.state}, e.work, config.Layer{Profile: &name}, trust.Open(e.state))
	if err != nil {
		t.Fatalf("the suggestion does not load: %v", err)
	}
	eg, _, err := res.Egress("sh", os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}

	// the same client at level tool: the named host works, another name and a direct address do not
	_, _, toolRun := netSessionAt(t, eg)
	out := toolRun(`
echo host=$(getent hosts api.test | awk '{print $1}')
exec 3<>/dev/tcp/` + fixtureIP + `/80 && { echo ping >&3; read -t 5 reply <&3; echo tcp=$reply; }; exec 3>&-
echo other=$(getent hosts internal.test >/dev/null 2>&1 && echo found || echo missing)
if exec 3<>/dev/tcp/8.8.8.8/80 2>/dev/null; then echo direct=open; else echo direct=refused; fi
`)
	if got := line(out, "host"); got != fixtureIP {
		t.Errorf("the named host did not resolve at tool: %q", got)
	}
	if got := line(out, "tcp"); got != "echo:ping" {
		t.Errorf("the named host did not connect at tool: %q", got)
	}
	if got := line(out, "other"); got != "missing" {
		t.Errorf("an unnamed host resolved at tool: %q", got)
	}
	if got := line(out, "direct"); got != "refused" {
		t.Errorf("a direct address connected at tool: %q", got)
	}

	// the learn session ends (its recording would be written then), and nothing on disk holds the recording: no file
	// under the test's directories has a recorded DNS entry
	if err := Stop(e.base, spec.ID); err != nil {
		t.Fatal(err)
	}
	WaitGone(e.base, spec.ID)
	filepath.WalkDir(filepath.Dir(e.base), func(p string, d fs.DirEntry, err error) error { // the test's root: runtime, state, project, config
		if err != nil || d.IsDir() {
			return nil
		}
		if b, _ := os.ReadFile(p); strings.Contains(string(b), `"kind": "dns"`) || strings.Contains(string(b), `"kind":"dns"`) {
			t.Errorf("a learn-mode recording was persisted: %s", p)
		}
		return nil
	})
}
