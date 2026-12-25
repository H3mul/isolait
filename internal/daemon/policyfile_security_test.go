//go:build security

package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/trust"
)

// workspace-policy 1.4: a policy file that allows one private address opens it for sessions of its project and for no
// other; the file is not visible inside, and its directory cannot be mounted.
func TestPolicyFileOpensAPrivateAddressForOneProject(t *testing.T) {
	const allowed, other = "192.168.77.10", "192.168.77.11"
	e := newEnv(t)
	f := startFixtures(t)
	root := filepath.Dir(e.base)
	api, web := filepath.Join(root, "api"), filepath.Join(root, "web")
	os.Mkdir(api, 0o755)
	os.Mkdir(web, 0o755)
	file, real, err := config.PolicyPath(e.cfg, api)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(file), 0o755)
	if err := os.WriteFile(file, []byte(fmt.Sprintf("path = %q\negress_allow = [%q]\n", real, allowed)), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ dir, want string }{{api, "echo:hi"}, {web, "refused"}} {
		res, err := config.Load(config.Paths{GlobalDir: e.cfg, StateDir: e.state}, c.dir, config.Layer{}, trust.Open(e.state))
		if err != nil {
			t.Fatal(err)
		}
		spec := e.spec(t, "sh")
		spec.Workdir, spec.Egress = c.dir, res.Config.Egress
		spec.NetTest = f.netTest()
		for _, ip := range []string{allowed, other} {
			spec.NetTest.Routes = append(spec.NetTest.Routes, fmt.Sprintf("%s:80=127.0.0.1:%d", ip, f.echoPort))
		}
		if err := Launch(spec, os.Args[0]); err != nil {
			t.Fatalf("cannot start the session: %v", err)
		}
		t.Cleanup(func() { Stop(e.base, spec.ID) })
		try := func(ip string) string {
			return "exec 3<>/dev/tcp/" + ip + "/80 2>/dev/null && { echo hi >&3; read -t 5 r <&3; echo " + ip + "=$r; } || echo " + ip + "=refused\n"
		}
		conn, raw, r := dialAttach(t, e, spec.ID, attach.HelloMsg{Mode: attach.ModeExec, Argv: []string{"bash", "-c", try(allowed) + try(other) +
			"test -e " + file + " && echo file=visible || echo file=absent\necho done-exec"}, Term: "xterm", Cols: 200, Rows: 50})
		if !r.OK {
			t.Fatalf("exec: %+v", r)
		}
		out := readUntil(t, conn, raw, "done-exec\r\n")
		if got := line(out, allowed); got != c.want {
			t.Errorf("%s: %s gives %q, want %q\n%s", c.dir, allowed, got, c.want, out)
		}
		if got := line(out, other); got != "refused" {
			t.Errorf("%s: the neighbour %s gives %q", c.dir, other, got)
		}
		if got := line(out, "file"); got != "absent" {
			t.Errorf("the policy file is visible in the sandbox: %q", out)
		}
		if _, err := AddMount(e.base, spec.ID, filepath.Dir(file), "x", true); err == nil || !strings.Contains(err.Error(), "refusing to mount") {
			t.Errorf("the policy file's directory was mounted: %v", err)
		}
	}
}
