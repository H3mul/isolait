//go:build security

package daemon

import (
	"fmt"
	"os"
	"testing"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/config"
)

// security-audit-tests 6.1, egress-policy 7.1 and 7.4: neither an allowed name that resolves to a private address nor a
// range that covers everything opens the local network to a session.
func TestPrivateAddressesStayClosedInASession(t *testing.T) {
	const private = "10.1.2.3" // what the fixture's internal.test resolves to
	for _, c := range []struct {
		entry, target, want string
	}{
		{"internal.test", "internal.test", "refused"},
		{"0.0.0.0/0", private, "refused"},
		{private, private, "echo:hi"}, // control: named by its address it opens, so the route and the script work
	} {
		e := newEnv(t)
		f := startFixtures(t)
		spec := e.spec(t, "sh")
		spec.Egress = config.EgressConfig{Level: "tool", Allow: []string{c.entry}}
		spec.NetTest = f.netTest()
		spec.NetTest.Routes = append(spec.NetTest.Routes, fmt.Sprintf("%s:80=127.0.0.1:%d", private, f.echoPort))
		if err := Launch(spec, os.Args[0]); err != nil {
			t.Fatal(err)
		}
		conn, raw, r := dialAttach(t, e, spec.ID, attach.HelloMsg{Mode: attach.ModeExec, Argv: []string{"bash", "-c",
			"exec 3<>/dev/tcp/" + c.target + "/80 && { echo hi >&3; read -t 5 r <&3; echo got=$r; } || echo got=refused\necho done-exec"}, Term: "xterm", Cols: 200, Rows: 50})
		if !r.OK {
			t.Fatalf("exec: %+v", r)
		}
		if out := readUntil(t, conn, raw, "done-exec\r\n"); line(out, "got") != c.want {
			t.Errorf("egress_allow %s: %s gives %q, want %q\n%s", c.entry, c.target, line(out, "got"), c.want, out)
		}
		Stop(e.base, spec.ID)
	}
}
