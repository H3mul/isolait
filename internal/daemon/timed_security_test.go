//go:build security

package daemon

import (
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/config"
)

// timed-egress 1.1 on the real kernel: the end of a time closes what is no longer allowed, leaves no denial, and the
// same host can be allowed again.
func TestTheEndOfATimeClosesConnections(t *testing.T) {
	e, spec, run := netSessionAt(t, config.EgressConfig{Level: "tool"})
	if _, err := EgressFor(e.base, spec.ID, "allow", "host:api.test", 3*time.Second); err != nil {
		t.Fatal(err)
	}
	out := run(`getent hosts api.test >/dev/null; exec 3<>/dev/tcp/` + fixtureIP + `/82 && { read -t 8 r <&3; echo first=$r; read -t 8 r2 <&3; echo second=$?; } || echo first=failed`)
	if line(out, "first") != "ready" || line(out, "second") != "1" {
		t.Errorf("open for a time, then closed (142 is a timeout): %q", out)
	}
	if out = run(`echo host=$(getent hosts api.test >/dev/null 2>&1 && echo found || echo missing)`); line(out, "host") != "missing" {
		t.Errorf("after the end: %q", out)
	}
	if st, err := Query(e.base, spec.ID); err != nil || len(st.Egress.Deny) != 0 || len(st.Timed) != 0 {
		t.Errorf("%+v %v", st.Egress, err)
	}
	if _, err := EgressChange(e.base, spec.ID, "allow", "host:api.test"); err != nil {
		t.Fatal(err)
	}
	if out = run(`echo host=$(getent hosts api.test >/dev/null 2>&1 && echo found || echo missing)`); line(out, "host") != "found" {
		t.Errorf("allowed again: %q", out)
	}
}
