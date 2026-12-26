//go:build security

package daemon

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// security-audit-tests 7.1: on WSL2 a session starts no Windows program and sees no Windows drive, WSL service or variable.
// The kernel's handler for Windows programs works where /init is hidden, so absent paths alone prove nothing: the same
// program is started on the host first, and that must work.
func TestWindowsIsOutOfReach(t *testing.T) {
	if b, _ := os.ReadFile("/proc/sys/fs/binfmt_misc/WSLInterop"); !strings.HasPrefix(string(b), "enabled") {
		t.Skip("not WSL2, or Windows programs are turned off on this system")
	}
	const program = "/mnt/c/Windows/System32/hostname.exe"
	b, err := os.ReadFile(program)
	if err != nil {
		t.Skipf("no Windows drive to take a program from: %v", err)
	}
	_, spec, run := hotSession(t, func(s *Spec) {
		s.HostEnv = append(s.HostEnv, "WSL_DISTRO_NAME=x", "WSL_INTEROP=/run/WSL/1_interop", "WSLENV=x")
	})
	copied := filepath.Join(spec.Workdir, "hostname.exe")
	if err := os.WriteFile(copied, b, 0o755); err != nil {
		t.Fatal(err)
	}

	// control: the host starts it (through any live interop socket: `make security` runs without WSL_INTEROP)
	socks, _ := filepath.Glob("/run/WSL/*_interop")
	var out []byte
	sock := ""
	for _, s := range append([]string{os.Getenv("WSL_INTEROP")}, socks...) {
		cmd := exec.Command(copied)
		cmd.Env, cmd.WaitDelay = append(os.Environ(), "WSL_INTEROP="+s), time.Second
		timer := time.AfterFunc(10*time.Second, func() { cmd.Process.Kill() })
		out, err = cmd.Output()
		timer.Stop()
		sock = s
		if err == nil && len(out) > 0 {
			break
		}
	}
	name := strings.TrimSpace(string(out))
	if err != nil || name == "" {
		t.Fatalf("the control failed, so this test would prove nothing: the host cannot start %s: %v", copied, err)
	}

	res := run(`cd ` + "/workspaces/" + spec.Name + ` && ls hostname.exe >/dev/null && echo there=yes
out=$(timeout 20 ./hostname.exe 2>&1); echo rc=$?; echo "said=$out" | tr -d '\r' | head -1
# with the socket named, WSL's helper does not have to look for it: what stops it then is that the socket is out of reach
out=$(WSL_INTEROP=` + sock + ` timeout 20 ./hostname.exe 2>&1); echo named_rc=$?; echo "named_said=$out" | tr -d '\r' | head -1
echo drives=$(ls -d /mnt /mnt/* 2>/dev/null | wc -l)
echo foreign=$(awk '/ - (9p|drvfs|virtiofs) /{print $5}' /proc/self/mountinfo | while read m; do ls -A "$m"; done | wc -l) # what is under a mask shows nothing
echo services=$(ls -d /run/WSL /init /usr/lib/wsl/lib/* 2>/dev/null | wc -l)
echo vars=$(env | grep -c -E '^WSL|/mnt/[a-z]/')`)
	if line(res, "there") != "yes" {
		t.Fatalf("the program is not in the session:\n%s", res)
	}
	for _, k := range []string{"", "named_"} {
		if line(res, k+"rc") == "0" || strings.Contains(line(res, k+"said"), name) {
			t.Errorf("a session started a Windows program:\n%s", res)
		}
	}
	for _, k := range []string{"drives", "foreign", "services", "vars"} {
		if line(res, k) != "0" {
			t.Errorf("%s = %q, want 0", k, line(res, k))
		}
	}
	t.Logf("on the host: %q; in the session: %.90q; with the socket named: %.90q", name, line(res, "said"), line(res, "named_said"))
}
