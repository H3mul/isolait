//go:build security

package cli

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/pty"
)

// End to end through the real binary on a real pty: the user's terminal is the pty slave, the tests type on the
// master and read what the terminal would show.

type e2e struct {
	t    *testing.T
	bin  string
	env  []string
	proj string // the project directory, named "api"
}

func newE2E(t *testing.T) *e2e {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", filepath.Join(bin, "isolait"), "../..").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	short, err := os.MkdirTemp("", "iso")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(short) })
	for _, d := range []string{"rt", "state", "cfg"} {
		os.Mkdir(filepath.Join(short, d), 0o700)
	}
	proj := filepath.Join(short, "api")
	os.Mkdir(proj, 0o755)
	proj, _ = filepath.EvalSymlinks(proj)
	e := &e2e{t: t, bin: filepath.Join(bin, "isolait"), proj: proj, env: append(os.Environ(),
		"PATH="+bin+":"+os.Getenv("PATH"), "TERM=xterm-256color",
		"XDG_RUNTIME_DIR="+filepath.Join(short, "rt"), "XDG_STATE_HOME="+filepath.Join(short, "state"), "XDG_CONFIG_HOME="+filepath.Join(short, "cfg"))}
	t.Cleanup(func() { // never leave a session behind
		out, _ := e.plain("list")
		for _, id := range sidRe.FindAllString(out, -1) {
			e.plain("stop", id)
		}
	})
	return e
}

// waitNoSessions waits for the session teardown that follows an agent exit to finish.
func (e *e2e) waitNoSessions() string {
	e.t.Helper()
	var out string
	for i := 0; i < 100; i++ {
		out, _ = e.plain("list")
		if strings.Contains(out, "no sessions running") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return out
}

// plain runs isolait without a terminal.
func (e *e2e) plain(args ...string) (string, error) {
	c := exec.Command(e.bin, args...)
	c.Dir, c.Env = e.proj, e.env
	out, err := c.CombinedOutput()
	return string(out), err
}

type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// onPTY runs isolait with a pty as its terminal.
type onPTY struct {
	t      *testing.T
	cmd    *exec.Cmd
	master *os.File
	shown  *syncBuf
	done   chan struct{}
}

func (e *e2e) onPTY(args ...string) *onPTY {
	e.t.Helper()
	master, slave, err := pty.Open()
	if err != nil {
		e.t.Skipf("no pty here: %v", err)
	}
	pty.SetSize(master, 100, 30)
	c := exec.Command(e.bin, args...)
	c.Dir, c.Env = e.proj, e.env
	c.Stdin, c.Stdout, c.Stderr = slave, slave, slave
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := c.Start(); err != nil {
		e.t.Fatal(err)
	}
	slave.Close()
	p := &onPTY{t: e.t, cmd: c, master: master, shown: &syncBuf{}, done: make(chan struct{})}
	go func() { io.Copy(p.shown, master); close(p.done) }()
	e.t.Cleanup(func() { c.Process.Kill(); c.Wait(); master.Close() })
	return p
}

func (p *onPTY) type_(s string) { p.master.Write([]byte(s)) }

func (p *onPTY) waitFor(want string) {
	p.t.Helper()
	for i := 0; i < 600; i++ {
		if strings.Contains(p.shown.String(), want) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	p.t.Fatalf("never saw %q on the terminal; it showed %q", want, p.shown.String())
}

func (p *onPTY) exitCode() int {
	p.t.Helper()
	ch := make(chan error, 1)
	go func() { ch <- p.cmd.Wait() }()
	select {
	case err := <-ch:
		if err == nil {
			return 0
		}
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		p.t.Fatal(err)
	case <-time.After(15 * time.Second):
		p.t.Fatalf("isolait did not exit; the terminal showed %q", p.shown.String())
	}
	return -1
}

func (e *e2e) requireSandbox(out string, err error) {
	e.t.Helper()
	if err != nil && (strings.Contains(out, "operation not permitted") || strings.Contains(out, "prerequisite")) {
		e.t.Skipf("this host cannot run sandboxes: %s", out)
	}
}

const leaderDetach = "\x1c" + "d"

func TestStartAttachDetachReattachExit(t *testing.T) {
	e := newE2E(t)
	p := e.onPTY("start", "sh")
	// the terminal echoes what is typed; r""esult only becomes "result" once the shell has run the command
	p.type_("echo r\"\"esult pwd=$(pwd) tty=$(test -t 0 && echo yes) size=$(stty size) en\"\"d\r")
	p.waitFor("result pwd=/workspaces/api tty=yes size=30 100 end")
	p.type_("export MARK=survived\r")
	// output the agent writes is sanitized before the user's terminal sees it
	p.type_("printf '\\033]52;c;aGk=\\007visible-text\\n'\r")
	p.waitFor("visible-text")
	if !strings.Contains(p.shown.String(), "\x1b]52;c;aGk=\a") {
		t.Error("the clipboard is not set right after a key")
	}
	p.type_("printf '\\033]52;c;?\\007\\033[>5unothing-read\\n'\r")
	p.waitFor("nothing-read")
	if strings.Contains(p.shown.String(), "\x1b]52;c;?") {
		t.Error("a query that reads the clipboard reached the terminal")
	}
	p.type_("\x1b[92;5u\x1b[100u") // leader, d in the encoding that is on now
	if code := p.exitCode(); code != 0 {
		t.Fatalf("detach exit status %d", code)
	}
	p.waitFor("[detached from ")
	if !strings.Contains(p.shown.String(), "\x1b[<1u") {
		t.Error("the user's shell keeps the key encoding of the agent")
	}

	out, err := e.plain("list")
	if err != nil || !strings.Contains(out, "detached") {
		t.Fatalf("a detached session must be listed as detached: %v\n%s", err, out)
	}

	// attach again without naming the session: the most recently used one is the target
	p2 := e.onPTY("attach")
	p2.type_("echo r\"\"esult mark=$MARK en\"\"d\r")
	p2.waitFor("result mark=survived end")
	if !strings.Contains(p2.shown.String(), "\x1b[>5u") {
		t.Error("the agent does not get its key encoding back")
	}
	if out, _ := e.plain("status"); !strings.Contains(out, "attached") {
		t.Errorf("status while attached:\n%s", out)
	}
	p2.type_("exit 3\r")
	if code := p2.exitCode(); code != 3 {
		t.Errorf("the agent's exit status 3 became %d", code)
	}
	p2.waitFor("the agent exited with status 3")
	// the session ended with its agent: nothing is left and there is nothing to attach to
	if out := e.waitNoSessions(); !strings.Contains(out, "no sessions running") {
		t.Errorf("after the agent exited the session is gone:\n%s", out)
	}
	if out, err := e.plain("attach"); err == nil || !strings.Contains(out, "no sessions running") {
		t.Errorf("attach after the end: %v\n%s", err, out)
	}
}

// agent-status 1.2 to 1.4: the title of the agent is that of the terminal, for as long as it is attached.
func TestTitleOfTheAgent(t *testing.T) {
	const title, own, back = "\x1b]2;◐ agent\a", "\x1b[22;2t", "\x1b]2;\a\x1b[23;2t"
	const agent = `printf '\033]0;◐ agent\007\033[21t\033]2;bad\001\007'; printf READY; while :; do sleep 0.2; done`
	e := newE2E(t)
	p := e.onPTY("start", "sh", "-c", agent)
	p.waitFor("READY")
	p.type_(leaderDetach)
	p.exitCode()
	p.waitFor(back)
	if out := p.shown.String(); !strings.Contains(out, own) || !strings.Contains(out, title) || strings.Contains(out, "[21t") || strings.Contains(out, "bad") {
		t.Errorf("%q", out)
	}
	p = e.onPTY("attach")
	p.waitFor(title)
	if out, err := e.plain("stop"); err != nil {
		t.Fatal(err, out)
	}
	p.exitCode()
	p.waitFor(back)

	os.MkdirAll(e.at("cfg/isolait"), 0o755)
	os.WriteFile(e.at("cfg/isolait/config"), []byte("agent_status = false\n"), 0o600)
	p = e.onPTY("start", "sh", "-c", agent)
	p.waitFor("READY")
	p.type_(leaderDetach)
	p.exitCode()
	p2 := e.onPTY("attach")
	time.Sleep(500 * time.Millisecond)
	p2.type_(leaderDetach)
	p2.exitCode()
	if out := p.shown.String() + p2.shown.String(); strings.Contains(out, "\x1b]2;") || strings.Contains(out, "\x1b]0;") || strings.Contains(out, ";2t") {
		t.Errorf("although it is off: %q", out)
	}
	e.plain("stop")
}

// clipboard-write 1.4: the setting holds for the session, wherever it is attached from.
func TestClipboardOff(t *testing.T) {
	e := newE2E(t)
	os.MkdirAll(e.at("cfg/isolait"), 0o755)
	os.WriteFile(e.at("cfg/isolait/config"), []byte("clipboard = false\n"), 0o600)
	p := e.onPTY("start", "sh")
	p.type_("printf '\\033]52;c;aGk=\\007visible-text\\n'\r")
	p.waitFor("visible-text")
	if strings.Contains(p.shown.String(), "\x1b]52") {
		t.Error("set although it is off")
	}
	p.type_("exit\r")
	p.exitCode()
}

func TestAlternateScreenAndTerminalRestoreAcrossDetach(t *testing.T) {
	e := newE2E(t)
	p := e.onPTY("start", "sh", "-c", `printf '\033[?1049h'; printf ALT-READY; while :; do sleep 0.2; done`)
	p.waitFor("ALT-READY")
	p.type_(leaderDetach)
	p.exitCode()
	if !strings.Contains(p.shown.String(), "\x1b[?1049l") {
		t.Error("detaching must leave the agent's alternate screen so the user's shell is visible again")
	}

	p2 := e.onPTY("attach")
	p2.waitFor("\x1b[?1049h") // the fresh terminal is put back into the alternate screen the agent is in
	p2.type_(leaderDetach)
	p2.exitCode()
}

func TestExecOnATerminal(t *testing.T) {
	e := newE2E(t)
	out, err := e.plain("start", "-d", "sh")
	e.requireSandbox(out, err)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	sid := sidRe.FindString(out)

	// no --sid: the only session is the target, so the command gets as far as needing a terminal
	if out, err := e.plain("exec", "--", "true"); err == nil || !strings.Contains(out, "needs a terminal") || strings.Contains(out, "no session") {
		t.Errorf("exec without a target: %v\n%s", err, out)
	}
	p := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", "echo in-sandbox:$(pwd):$(ls /workspaces); exit 4")
	p.waitFor("in-sandbox:/workspaces/api:api")
	if code := p.exitCode(); code != 4 {
		t.Errorf("exec exit status %d, want 4", code)
	}
	// exec is not use of the session and does not change its state
	if out, _ := e.plain("list"); !strings.Contains(out, "detached") {
		t.Errorf("an exec must not change the session's state:\n%s", out)
	}

	// closing the terminal ends the exec'd process: it does not linger in the sandbox
	p2 := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", "echo up; sleep 300")
	p2.waitFor("up")
	p2.cmd.Process.Signal(syscall.SIGHUP) // what closing the terminal does to its client
	gone := make(chan error, 1)
	go func() { gone <- p2.cmd.Wait() }()
	select {
	case <-gone:
	case <-time.After(10 * time.Second):
		st, _ := os.ReadFile("/proc/" + strconv.Itoa(p2.cmd.Process.Pid) + "/status")
		t.Fatalf("isolait exec did not exit after its terminal went away:\n%s", st)
	}
	time.Sleep(3 * time.Second)
	p3 := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", "echo n=$(ls /proc | grep -c '^[0-9]*$')")
	p3.waitFor("n=")
	p3.exitCode()
	// (the shell, grep and ls of this probe are all that may be left besides the shim and nothing sleeps)
	if strings.Contains(p3.shown.String(), "sleep") {
		t.Error("the abandoned exec process is still around")
	}
}

func TestAttachAndExecNeedATerminal(t *testing.T) {
	e := newE2E(t)
	out, err := e.plain("start", "-d", "sh")
	e.requireSandbox(out, err)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	sid := sidRe.FindString(out)
	for _, args := range [][]string{{"attach", sid}, {"--sid", sid, "exec", "--", "true"}} {
		if out, err := e.plain(args...); err == nil || !strings.Contains(out, "needs a terminal") {
			t.Errorf("%v without a terminal: %v\n%s", args, err, out)
		}
	}
}

// 4.6 end to end: the leader prompt runs isolait commands against the session you are attached to, shows the
// result without disturbing the agent, and keeps the agent usable afterwards.
func TestLeaderPromptInASession(t *testing.T) {
	e := newE2E(t)
	p := e.onPTY("start", "sh")
	p.type_("echo r\"\"esult first en\"\"d\r")
	p.waitFor("result first end")

	p.type_("\x1c:")
	p.waitFor("\x1b[?1049h") // a normal-screen agent: the prompt is an overlay on the alternate screen
	p.type_("status\r")
	p.waitFor("attached") // the status of this very session, in a box
	p.waitFor("profile  default")
	p.waitFor("press a key")
	p.type_("q") // it closes the box and does not reach the agent
	p.waitFor("\x1b[?1049l")
	// commands that attach or start are refused in the prompt
	p.type_("\x1c:attach\r")
	p.waitFor("not available in the prompt")
	p.waitFor("\x1b[?1049l")

	// Tab takes the name of a mount, and ~ is the home of the user
	os.MkdirAll(e.at("shared"), 0o755)
	p.type_("\x1c:mount " + e.at("sha") + "\t")
	p.waitFor("> mount " + e.at("sha"))
	time.Sleep(300 * time.Millisecond) // the search for suggestions
	p.type_("\t\r")
	p.waitFor("mounted " + e.at("shared"))
	p.waitFor("\x1b[?1049l")
	time.Sleep(1700 * time.Millisecond) // the result closes
	p.type_("\x1c:unmount s")
	p.waitFor("hared")
	time.Sleep(300 * time.Millisecond)
	p.type_("\t\r")
	p.waitFor("unmounted shared")
	time.Sleep(1700 * time.Millisecond)

	// Up brings the last command back
	p.type_("\x1c:\x1b[A")
	time.Sleep(200 * time.Millisecond)
	p.type_("\x7f\x7f\x7f\x7f\x7f\x7fnosuch\r") // unmount shared
	p.waitFor("no mount named")
	time.Sleep(1700 * time.Millisecond)

	// Escape dismisses without running anything, and the agent keeps working
	p.type_("\x1c:stop\x1b")
	time.Sleep(300 * time.Millisecond)
	p.type_("echo r\"\"esult second en\"\"d\r")
	p.waitFor("result second end")
	if out, _ := e.plain("list"); !strings.Contains(out, "attached") {
		t.Errorf("a dismissed :stop must leave the session running:\n%s", out)
	}

	// and the prompt can really act: stop ends the session you are in
	p.type_("\x1c:stop\r")
	p.exitCode()
	eventually(t, "the session to be gone", func() bool {
		out, _ := e.plain("list")
		return strings.Contains(out, "no sessions running")
	})

	// a resumed session has the commands from before
	p = e.onPTY("resume", "--last", "sh")
	p.type_("echo r\"\"esult third en\"\"d\r")
	p.waitFor("result third end")
	p.type_("\x1c:\x1b[A")
	p.waitFor("> stop")
	p.type_("\x1b[A")
	p.waitFor("> unmount nosuch")
	p.type_("\x1b[B\r") // stop
	p.exitCode()
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// 3.4: commands without a session id follow recency: stopping the most recent session moves them to the other.
func TestCommandsFollowTheMostRecentSession(t *testing.T) {
	e := newE2E(t)
	start := func() string {
		out, err := e.plain("start", "-d", "sh", "-c", "sleep 300")
		if err != nil {
			t.Fatalf("start: %v\n%s", err, out)
		}
		return sidRe.FindString(out)
	}
	a := start()
	time.Sleep(1100 * time.Millisecond) // distinct start times
	b := start()
	if a == "" || b == "" || a == b {
		t.Fatalf("sessions %q %q", a, b)
	}
	if out, err := e.plain("status"); err != nil || !strings.Contains(out, "session  "+b) {
		t.Fatalf("status should target the newest session %s: %v\n%s", b, err, out)
	}
	if out, err := e.plain("stop", b); err != nil {
		t.Fatalf("stop: %v\n%s", err, out)
	}
	if out, err := e.plain("status"); err != nil || !strings.Contains(out, "session  "+a) {
		t.Fatalf("status should follow to %s: %v\n%s", a, err, out)
	}
	if out, err := e.plain("stop", a); err != nil {
		t.Fatalf("stop: %v\n%s", err, out)
	}
	if out, err := e.plain("status"); err == nil || !strings.Contains(out, "no sessions running") {
		t.Fatalf("nothing running: %v\n%s", err, out)
	}
}

// 4.1: kill-server ends every session through the real binary, and is a no-op that succeeds with none.
func TestKillServerEndToEnd(t *testing.T) {
	e := newE2E(t)
	if out, err := e.plain("kill-server"); err != nil || !strings.Contains(out, "no sessions running") {
		t.Fatalf("with none: %v\n%s", err, out)
	}
	var ids []string
	for i := 0; i < 3; i++ {
		out, err := e.plain("start", "-d", "sh", "-c", "sleep 300")
		e.requireSandbox(out, err)
		if err != nil {
			t.Fatalf("start: %v\n%s", err, out)
		}
		ids = append(ids, sidRe.FindString(out))
	}
	out, err := e.plain("kill-server")
	if err != nil {
		t.Fatalf("kill-server: %v\n%s", err, out)
	}
	for _, id := range ids {
		if !strings.Contains(out, "stopped "+id) {
			t.Errorf("%s not reported:\n%s", id, out)
		}
	}
	if out, _ := e.plain("list"); !strings.Contains(out, "no sessions running") {
		t.Errorf("sessions remain:\n%s", out)
	}
}
