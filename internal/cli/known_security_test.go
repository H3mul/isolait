//go:build security

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/trust"
)

func (e *e2e) dir(name string) string {
	for _, kv := range e.env {
		if v, ok := strings.CutPrefix(kv, name+"="); ok && strings.Contains(v, "iso") {
			return v
		}
	}
	e.t.Fatalf("no %s", name)
	return ""
}

// security-audit-tests 6.1, bugs fixed on 2026-12-25, here with a real session: what the agent leaves in its home
// does not hang a host command, and a credential file does not become part of the profile (home-profiles 7.3, 7.5).
func TestWhatTheAgentLeavesInItsHome(t *testing.T) {
	e := newE2E(t)
	cfg := e.dir("XDG_CONFIG_HOME")
	decl := filepath.Join(cfg, "isolait", "profiles", "default", "home")
	os.MkdirAll(decl, 0o755)
	os.WriteFile(filepath.Join(decl, ".toolrc"), []byte("mine\n"), 0o644)
	if out, err := e.plain("start", "-d", "sh", "-c", "mkdir -p ~/.config/gh && echo token > ~/.config/gh/hosts.yml && rm ~/.toolrc && mkfifo ~/.toolrc && sleep 60"); err != nil {
		t.Fatalf("start: %v\n%s", err, out)
	}
	live := ""
	for i := 0; i < 100 && live == ""; i++ {
		time.Sleep(50 * time.Millisecond)
		m, _ := filepath.Glob(filepath.Join(e.dir("XDG_STATE_HOME"), "isolait", "profiles", "default", "home", ".toolrc"))
		if len(m) == 1 {
			if fi, err := os.Lstat(m[0]); err == nil && fi.Mode()&os.ModeNamedPipe != 0 {
				live = m[0]
			}
		}
	}
	if live == "" {
		t.Fatal("the agent's pipe never appeared in the live home")
	}
	start := time.Now()
	out, _ := e.plain("profile", "diff")
	if took := time.Since(start); took > 5*time.Second || !strings.Contains(out, "not comparable") {
		t.Errorf("profile diff took %v:\n%s", took, out)
	}
	out, err := e.plain("profile", "pull", "default", ".config/gh/hosts.yml")
	if _, serr := os.Stat(filepath.Join(decl, ".config/gh/hosts.yml")); err == nil || serr == nil {
		t.Errorf("a credential file was pulled into the profile (%v):\n%s", err, out)
	}
}

// home-profiles 7.8 and egress-policy 7.4: a config that comes with a project cannot weaken isolation, also after trust.
func TestCommittedConfigCannotWeakenASession(t *testing.T) {
	e := newE2E(t)
	for _, c := range []struct{ key, line string }{
		{"allow_userns", "allow_userns = true"},
		{"inherit_env", "inherit_env = true"},
		{"leader", `leader = "ctrl-a"`},
		{"egress_allow", `egress_allow = ["192.168.77.10"]`},
	} {
		os.MkdirAll(filepath.Join(e.proj, ".isolait"), 0o755)
		os.WriteFile(filepath.Join(e.proj, ".isolait", "config"), []byte(c.line+"\n"), 0o644)
		if out, err := e.plain("trust"); err == nil || !strings.Contains(out, c.key) {
			t.Errorf("%s: trust accepts the file (%v):\n%s", c.key, err, out)
		}
		// as if an older isolait had trusted it: the start refuses as well
		if err := trust.Open(filepath.Join(e.dir("XDG_STATE_HOME"), "isolait")).Add(trust.Sum([]byte(c.line+"\n")), "config"); err != nil {
			t.Fatal(err)
		}
		out, err := e.plain("start", "-d", "sleep", "60")
		if err == nil || !strings.Contains(out, c.key) {
			t.Errorf("%s: the session started, or the refusal does not name the key (%v):\n%s", c.key, err, out)
		}
		if l, _ := e.plain("list"); !strings.Contains(l, "no sessions running") {
			t.Errorf("%s: a session is running:\n%s", c.key, l)
			e.plain("kill-server")
		}
	}
}
