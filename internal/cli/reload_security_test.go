//go:build security

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/ctl"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/session"
)

func (e *e2e) config(text string) {
	os.MkdirAll(e.at("cfg/isolait"), 0o755)
	os.WriteFile(e.at("cfg/isolait/config"), []byte(text), 0o600)
}

func (e *e2e) projectConfig(text string) {
	os.MkdirAll(filepath.Join(e.proj, ".isolait"), 0o755)
	os.WriteFile(filepath.Join(e.proj, ".isolait/config"), []byte(text), 0o644)
}

// waits for a new text on the terminal, after what it shows now.
func (p *onPTY) after(want string, do func()) {
	p.t.Helper()
	from := len(p.shown.String())
	do()
	for range 600 {
		if strings.Contains(p.shown.String()[from:], want) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	p.t.Fatalf("never saw %q; it showed %q", want, p.shown.String()[from:])
}

// reload-config 1.1, 1.3, 2.1 to 2.3: the settings reach a running session, its terminal and the process that asks.
func TestReloadInASession(t *testing.T) {
	e := newE2E(t)
	e.config("agent_requests = false\n")
	p := e.onPTY("start", "sh")
	p.type_("echo r\"\"eady\r")
	p.waitFor("ready")
	sid := sidRe.FindString(e.must("list"))
	e.must("allow", "port", "3999")
	if out := e.must("reload-config"); out != "nothing changed\n" {
		t.Errorf("%q", out)
	}

	e.config("leader = \"ctrl-a\"\nclipboard = fals\n")
	if out, err := e.plain("reload-config"); err == nil || !strings.Contains(out, "isolait/config") {
		t.Errorf("a broken file: %v %s", err, out)
	}
	if st := e.status(sid); st.NoClipboard || st.RequestsWanted || st.AnswerDelay != 5*time.Second {
		t.Errorf("a broken file changed something: %+v", st)
	}

	e.config("leader = \"ctrl-a\"\nanswer_delay = \"1s\"\nclipboard = false\nenv = [\"SOME_NAME\"]\n[limits]\nmemory = \"4G\"\n")
	out := e.must("reload-config", sid)
	for _, want := range []string{"leader: ctrl-a, was ctrl-\\\n", "answer_delay: 1s, was 5s\n", "clipboard: false, was true\n", "agent_requests: true, was false\n", "from the next start: env, limits.memory\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in %s", want, out)
		}
	}
	st := e.status(sid)
	if !st.NoClipboard || !st.RequestsWanted || st.AnswerDelay != time.Second || st.Requests != daemon.RequestsOn || len(st.Ports) != 1 {
		t.Errorf("%+v", st)
	}
	if base, _ := filepath.Glob(e.at("rt") + "/isolait"); len(base) == 1 {
		if a, err := daemon.AgentPolicy(base[0], sid); err != nil || a.Leader != "Ctrl-A" || !a.Requests {
			t.Errorf("the agent is told %+v, %v", a, err)
		}
	}
	p.type_("printf '\\033]52;c;aGk=\\007vis''ible\\n'\r")
	p.waitFor("visible")
	if strings.Contains(p.shown.String(), "\x1b]52") {
		t.Error("the clipboard is still set")
	}

	// the next question has the new time, on both sides: a second is enough, and with a longer one it is not
	time.Sleep(1200 * time.Millisecond) // the agent hears of it within a second
	p.type_("isolait request port 3998; echo go\"\"t $?\r")
	p.waitFor("Esc denies")
	p.after("got 0", func() { p.type_("y") })
	e.config("leader = \"ctrl-b\"\nanswer_delay = \"3s\"\n")
	p.type_("\x01:reload-config\r") // in the prompt, with the leader of before
	p.waitFor("leader: ctrl-b, was ctrl-a")
	p.waitFor("press a key")
	p.type_("q")
	time.Sleep(300 * time.Millisecond)
	p.type_("isolait request port 3997; echo go\"\"t $?\r")
	p.waitFor("keys work in 3 s")
	time.Sleep(1500 * time.Millisecond)
	p.type_("y") // too early
	time.Sleep(700 * time.Millisecond)
	if st := e.status(sid); len(st.Ports) != 2 {
		t.Errorf("the old time still holds: %v", st.Ports)
	}
	time.Sleep(1500 * time.Millisecond)
	p.type_("n")
	p.type_("\x02d")
	p.exitCode()

	// off again
	e.config("agent_requests = false\n")
	e.must("reload-config")
	if st := e.status(sid); st.RequestsWanted || st.Requests == daemon.RequestsOn {
		t.Errorf("%+v", st.Requests)
	}
	if out, err := e.plain("exec", "--", "sh", "-c", "isolait reload-config"); err == nil {
		t.Errorf("without a terminal: %s", out)
	}
	x := e.onPTY("exec", "--", "sh", "-c", "isolait reload-config; echo code=$?")
	x.waitFor("code=")
	if strings.Contains(x.shown.String(), "code=0") {
		t.Errorf("from the sandbox: %s", x.shown.String())
	}
}

// reload-config 2.2, 3.3: a project's config that is not trusted changes nothing until the user said yes to what it says.
func TestReloadAsksForTrust(t *testing.T) {
	e := newE2E(t)
	e.config("answer_delay = \"1s\"\n")
	e.projectConfig("clipboard = false\n")
	e.must("trust")
	p := e.onPTY("start", "sh")
	p.type_("echo r\"\"eady\r")
	p.waitFor("ready")
	sid := sidRe.FindString(e.must("list"))
	off := func(want bool, why string) {
		t.Helper()
		if st := e.status(sid); st.NoClipboard != want {
			t.Errorf("%s: the clipboard is off: %v", why, st.NoClipboard)
		}
	}
	off(true, "start")
	p.type_("rm -rf .isolait; mv .isolait x; (echo '#' > .isolait/config); echo tri\"\"ed\r") // the sandbox cannot take it away
	p.waitFor("tried")
	if b, err := os.ReadFile(filepath.Join(e.proj, ".isolait/config")); string(b) != "clipboard = false\n" {
		t.Errorf("the sandbox changed the config: %q %v", b, err)
	}

	e.projectConfig("agent_status = false\n")
	out := e.must("reload-config") // nobody can be asked
	if !strings.Contains(out, "stays off: clipboard, because ") || !strings.Contains(out, "isolait trust") || !strings.Contains(out, "not trusted") {
		t.Error(out)
	}
	off(true, "no terminal")

	shell := e.onPTY("reload-config") // Ctrl-C applies nothing
	shell.waitFor("agent_status = false")
	shell.waitFor("Esc denies")
	e.config("answer_delay = \"2s\"\n")
	shell.type_("\x03")
	if code := shell.exitCode(); code != 130 {
		t.Errorf("Ctrl-C: %d", code)
	}
	if st := e.status(sid); st.AnswerDelay != time.Second {
		t.Error("Ctrl-C applied something")
	}

	e.config("answer_delay = \"1500ms\"\n")
	p.type_("\x1c:reload-config\r") // in the prompt, and the file changes under the question
	p.waitFor("a question follows")
	p.waitFor("agent_status = false")
	p.waitFor("Esc denies")
	if st := e.status(sid); st.AnswerDelay != time.Second {
		t.Error("applied before the answer")
	}
	e.config("answer_delay = \"1s\"\n")
	e.projectConfig("agent_requests = false\n")
	p.after("stays off: clipboard", func() { p.type_("y") })
	if st := e.status(sid); !st.NoClipboard || st.NoTitles || !st.RequestsWanted {
		t.Errorf("a yes counts for other bytes, or loosens the session: %+v", st)
	}
	p.type_("q")
	time.Sleep(300 * time.Millisecond)

	shell = e.onPTY("reload-config")
	shell.waitFor("agent_requests = false")
	shell.waitFor("Esc denies")
	shell.after("clipboard: true, was false", func() { shell.type_("y") })
	if code := shell.exitCode(); code != 0 {
		t.Error(code)
	}
	if st := e.status(sid); st.NoClipboard || st.RequestsWanted {
		t.Errorf("after a yes: %+v", st)
	}

	e.projectConfig("clipboard = false\n#\n")
	p.type_("\x1c:reload-config\r") // no, and it is not asked again
	p.waitFor("clipboard = false")
	time.Sleep(1500 * time.Millisecond)
	p.after("stays off: agent_requests", func() {
		p.type_("\x1b")
		time.Sleep(1200 * time.Millisecond)
		p.type_("q")
		time.Sleep(300 * time.Millisecond)
	})
	p.after("stays off: agent_requests", func() { p.type_("\x1c:reload-config\r") })
	p.type_("q")
	time.Sleep(300 * time.Millisecond)
	p.type_("\x1cd")
	p.exitCode()
}

// reload-config 3.4: the same question before a start.
func TestStartAsksForTrust(t *testing.T) {
	e := newE2E(t)
	e.config("answer_delay = \"1s\"\n")
	e.projectConfig("clipboard = false\n")
	p := e.onPTY("start", "sh")
	p.waitFor("clipboard = false")
	p.waitFor("Esc denies")
	if out := e.must("list"); !strings.Contains(out, "no sessions") {
		t.Errorf("started before the answer: %s", out)
	}
	p.type_("\x03")
	p.waitFor("nothing was started")
	if code := p.exitCode(); code != 130 {
		t.Error(code)
	}

	p = e.onPTY("start", "sh")
	p.waitFor("Esc denies")
	p.type_("n")
	p.waitFor("not trusted")
	p.type_("echo r\"\"eady\r")
	p.waitFor("ready")
	if st := e.status(sidRe.FindString(e.must("list"))); st.NoClipboard {
		t.Error("a no applies the file")
	}
	p.type_("exit\r")
	p.exitCode()
	e.waitNoSessions()

	p = e.onPTY("start", "sh") // it remembers the no
	p.waitFor("not trusted")
	p.type_("echo r\"\"eady; exit\r")
	p.waitFor("ready")
	p.exitCode()
	if strings.Contains(p.shown.String(), "permission request") {
		t.Error("asked again")
	}
	e.waitNoSessions()

	e.projectConfig("clipboard = false\n# 2\n")
	out, err := e.plain("start", "-d", "sleep", "100")
	e.requireSandbox(out, err)
	if err != nil || !strings.Contains(out, "not trusted") {
		t.Errorf("%v %s", err, out)
	}
	e.must("stop")
	e.waitNoSessions()

	p = e.onPTY("resume", "--last", "sh")
	p.waitFor("# 2")
	p.waitFor("Esc denies")
	p.after("$", func() { p.type_("y") })
	eventually(t, "the session", func() bool { return sidRe.MatchString(e.must("list")) })
	if st := e.status(sidRe.FindString(e.must("list"))); !st.NoClipboard {
		t.Error("a yes does not apply the file")
	}
}

// reload-config 2.4
func TestReloadOfAnOldSession(t *testing.T) {
	d, base := testDeps(t)
	dir := t.TempDir()
	id, err := session.Create(base, dir, func(string) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ctl.Listen(session.SocketPath(base, id))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go srv.Serve(func(r ctl.Request) (any, error) {
		switch r.Op {
		case "ping":
			return "pong", nil
		case "status":
			return daemon.Status{ID: id, Profile: "default", Workdir: dir}, nil
		}
		return nil, fmt.Errorf("unknown operation %q", r.Op)
	})
	if out, err := run(t, d, "--sid", id, "reload-config"); err == nil || !strings.Contains(err.Error(), "older isolait") {
		t.Errorf("%v %s", err, out)
	}
}

func cmdline(pid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	return string(b)
}

// agent-name 1.1, 1.2
func TestTheTerminalNamesTheProgram(t *testing.T) {
	e := newE2E(t)
	p := e.onPTY("start", "sh")
	name := func(p *onPTY, want string) {
		t.Helper()
		eventually(t, "the name "+want+", not "+strconv.Quote(cmdline(p.cmd.Process.Pid)), func() bool { return cmdline(p.cmd.Process.Pid) == want+"\x00" })
		if b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", p.cmd.Process.Pid)); string(b) != "isolait\n" {
			t.Errorf("comm is %q", b)
		}
	}
	p.type_("echo r\"\"eady\r")
	p.waitFor("ready")
	name(p, "sh")
	p.type_("sleep 100 & sleep 4\r")
	name(p, "sleep")
	name(p, "sh") // the one in the background does not count
	p.type_("ln -s $(command -v sleep) /tmp/'a b'; /tmp/'a b' 3; echo fin\"\"ished\r")
	time.Sleep(1500 * time.Millisecond)
	name(p, "sh")
	p.waitFor("finished")
	e.config("agent_status = false\n")
	e.must("reload-config")
	own := e.bin + "\x00start\x00sh\x00"
	eventually(t, "the own command line", func() bool { return cmdline(p.cmd.Process.Pid) == own })
	x := e.onPTY("attach")
	x.waitFor("already has a client")
	e.config("")
	e.must("reload-config")
	name(p, "sh")
	p.type_("\x1c:sta") // what was made from the arguments is not overwritten
	p.waitFor("> sta")
	p.waitFor("tus")
	p.type_("\x1b")
	time.Sleep(200 * time.Millisecond)
	p.type_("\x1cd")
	p.exitCode()

	p = e.onPTY("attach")
	name(p, "sh")
	x = e.onPTY("exec", "--", "sh", "-c", "echo in; sleep 3")
	x.waitFor("in")
	time.Sleep(1200 * time.Millisecond)
	if got := cmdline(x.cmd.Process.Pid); !strings.HasPrefix(got, e.bin+"\x00exec\x00") {
		t.Errorf("exec is shown as %q", got)
	}
}

// paste-images 1.1, 1.3, 1.4
func TestPasteAnImage(t *testing.T) {
	e := newE2E(t)
	src := e.at("shot.png")
	os.WriteFile(src, []byte(png), 0o600)
	os.WriteFile(e.at("key"), []byte("private"), 0o600)
	p := e.onPTY("start", "sh")
	p.type_("echo r\"\"eady\r")
	p.waitFor("ready")
	paste := func(s string) { p.type_("\x1b[200~" + s + "\x1b[201~") }
	p.type_("tail -c +2 ")
	paste(src)
	p.after("PNG", func() { p.type_(" | head -c 3; echo; echo en\"\"d1\r") })
	p.waitFor("end1")
	if !strings.Contains(p.shown.String(), "/isolait/pasted/image-") {
		t.Error(p.shown.String())
	}
	p.type_("( : > /isolait/pasted/x ) 2>&1; rm -f /isolait/pasted/* 2>&1; ls /isolait/pasted | wc -l; echo en\"\"d2\r")
	p.waitFor("end2")
	if s := p.shown.String(); strings.Count(s, "Read-only file system") < 2 || !strings.Contains(s, "\r\n1\r\n") {
		t.Errorf("the sandbox can write there: %s", s)
	}
	p.after(e.at("key"), func() { p.type_("cat "); paste(e.at("key")) })
	p.type_("\x15echo typed ") // typed, it is text
	p.after(src, func() { p.type_(src) })

	// the session puts the path on the clipboard, from another terminal, and the user pastes it
	p.type_("\r")
	x := e.onPTY("exec", "--", "sh")
	x.type_("printf '\\033]52;c;%s\\007do\"\"ne\\n' $(printf %s " + src + " | base64 -w0)\r")
	x.waitFor("\x1b]52;c;")
	p.after(src, func() { p.type_("echo "); paste(src) })
	p.type_("\r\x1cd")
	p.exitCode()
	dirs, _ := filepath.Glob(e.at("rt") + "/isolait/*/pasted/*")
	if len(dirs) != 1 {
		t.Errorf("%q", dirs)
	}
	e.must("stop")
	e.waitNoSessions()
	if left, _ := filepath.Glob(e.at("rt") + "/isolait/*/pasted"); len(left) > 0 {
		t.Errorf("left behind: %q", left)
	}
}
