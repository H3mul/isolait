//go:build security

package daemon

import (
	"strconv"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/config"
)

// The runtime policy against the real kernel: a session at the default level reaches nothing, `allow egress` opens a
// name, and `deny egress` of that name closes a connection that was open through it, while a new connect is refused.
func TestAllowAndDenyEgressInARunningSession(t *testing.T) {
	e, spec, run := netSessionAt(t, config.EgressConfig{Level: "tool"})

	if out := run(`echo host=$(getent hosts api.test >/dev/null 2>&1 && echo found || echo missing)`); line(out, "host") != "missing" {
		t.Fatalf("a name outside the tool set resolved before allow: %q", out)
	}
	st, err := EgressChange(e.base, spec.ID, "allow", "host:api.test")
	if err != nil {
		t.Fatalf("allow egress host:api.test: %v", err)
	}
	if len(st.Allow) != 1 || st.Allow[0] != "api.test" || st.Level != "tool" {
		t.Errorf("status after allow: %+v", st)
	}
	if out := run(`echo host=$(getent hosts api.test | awk '{print $1}')`); line(out, "host") != "93.184.216.34" {
		t.Fatalf("the allowed name did not resolve without a restart: %q", out)
	}

	// deny the name while a connection made through it is open: the connection closes
	go func() {
		time.Sleep(1500 * time.Millisecond)
		if _, err := EgressChange(e.base, spec.ID, "deny", "host:api.test"); err != nil {
			t.Errorf("deny egress host:api.test: %v", err)
		}
	}()
	out := run(`exec 3<>/dev/tcp/` + fixtureIP + `/82 && { read -t 8 r <&3; echo first=$r; read -t 8 r2 <&3; echo second=$?; } || echo first=failed`)
	if got := line(out, "first"); got != "ready" {
		t.Fatalf("the connection through the allowed name did not open: %q", out)
	}
	if got := line(out, "second"); got != "1" {
		t.Errorf("the connection survived the deny (read rc %q, 142 is a timeout): %q", got, out)
	}

	out = run(`echo host=$(getent hosts api.test >/dev/null 2>&1 && echo found || echo missing); exec 3<>/dev/tcp/93.184.216.34/82 2>/dev/null && echo tcp=connected || echo tcp=refused`)
	if line(out, "host") != "missing" || line(out, "tcp") != "refused" {
		t.Errorf("after the deny: %q (the name must stop resolving and a new connect must be refused)", out)
	}
	st2, err := Query(e.base, spec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(st2.Egress.Deny) != 1 || len(st2.Egress.Changes) != 2 {
		t.Errorf("status after the changes: %+v", st2.Egress)
	}
}

// Denials are visible: refused lookups and a refused direct connect appear in status with their counts and the
// command that would allow each, and both fail fast on the client side (a refused name is NXDOMAIN, a refused connect
// a refused connection).
func TestDenialsAreVisibleInStatus(t *testing.T) {
	e, spec, run := netSessionAt(t, config.EgressConfig{Level: "tool"})
	out := run(`
s=$(date +%s%N); for i in 1 2 3; do getent hosts registry.test >/dev/null 2>&1; done; echo lookups_ms=$(( ($(date +%s%N) - s) / 1000000 ))
s=$(date +%s%N); exec 3<>/dev/tcp/` + fixtureIP + `/80 2>/dev/null && echo tcp=connected || echo tcp=refused; echo connect_ms=$(( ($(date +%s%N) - s) / 1000000 ))
`)
	if line(out, "tcp") != "refused" {
		t.Fatalf("a direct connect was not refused: %q", out)
	}
	if ms, _ := strconv.Atoi(line(out, "connect_ms")); ms > 3000 {
		t.Errorf("the refused connect took %d ms", ms)
	}
	if ms, _ := strconv.Atoi(line(out, "lookups_ms")); ms > 5000 {
		t.Errorf("three refused lookups took %d ms", ms)
	}
	st, err := Query(e.base, spec.ID)
	if err != nil {
		t.Fatal(err)
	}
	var sawName, sawAddr bool
	for _, r := range st.Refusals {
		if r.Kind == "dns" && r.What == "registry.test" && r.Count >= 3 && r.Suggest == "isolait allow egress host:registry.test" {
			sawName = true
		}
		if r.Kind == "connect" && r.What == fixtureIP && r.Suggest == "isolait allow egress cidr:"+fixtureIP {
			sawAddr = true
		}
	}
	if !sawName || !sawAddr {
		t.Errorf("status refusals %+v: the refused name (each lookup asks for A and AAAA: at least 3) and address need their commands", st.Refusals)
	}
}
