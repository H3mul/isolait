//go:build security

package cli

import (
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	allowKey  = "\x1b[C"
	refuseKey = "\x1b[D"
)

// agent-requests: the agent asks in a real session, the user answers in its terminal, and the change holds at once.
func TestRequestsInARealSession(t *testing.T) {
	e := newE2E(t)
	gitProject(t, e.proj)
	os.WriteFile(filepath.Join(e.proj, ".git/info/exclude"), []byte("build/\n"), 0o644)
	os.Mkdir(filepath.Join(e.proj, "build"), 0o755)
	os.WriteFile(filepath.Join(e.proj, "build/old"), []byte("old"), 0o644)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("from-the-host")) }))
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)

	out, err := e.plain("start", "-d", "--no-review", "sh")
	e.requireSandbox(out, err)
	if err != nil {
		t.Fatal(err, out)
	}
	list, _ := e.plain("list")
	sid := sidRe.FindString(list)
	agent := func(script string) *onPTY { return e.onPTY("--sid", sid, "exec", "--", "sh", "-c", script) }
	ends := func(p *onPTY, code int, parts ...string) {
		t.Helper()
		got := p.exitCode()
		<-p.done
		out := strings.ReplaceAll(p.shown.String(), "\r", "")
		if got != code {
			t.Errorf("exit %d, want %d: %s", got, code, out)
		}
		for _, x := range parts {
			if !strings.Contains(out, x) {
				t.Errorf("want %q in %s", x, out)
			}
		}
	}
	quick := func(code int, script string, parts ...string) {
		t.Helper()
		start := time.Now()
		ends(agent(script), code, parts...)
		if time.Since(start) > 4*time.Second {
			t.Errorf("%s: a question was asked, or it is slow", script)
		}
	}
	user := e.onPTY("attach", sid)
	user.type_("echo the-agent\n")
	user.waitFor("the-agent")
	// answered waits for the question and answers it as soon as its keys work
	answered := func(title, key string) {
		t.Helper()
		user.waitFor(title)
		user.type_(key + "\r") // too early: ignored
		n := strings.Count(user.shown.String(), "Enter confirms")
		for i := 0; i < 300 && strings.Count(user.shown.String(), "Enter confirms") == n; i++ {
			time.Sleep(25 * time.Millisecond)
		}
		user.type_(key)
		time.Sleep(200 * time.Millisecond)
		user.type_("\r")
	}

	quick(1, "isolait whoami check port "+port, "isolait request port "+port, "say why in the chat")
	start := time.Now()
	p := agent("isolait request port " + port + " && curl -s http://127.0.0.1:" + port)
	answered("The agent asks for port "+port, allowKey)
	ends(p, 0, "granted", "from-the-host")
	if time.Since(start) < 5*time.Second {
		t.Error("a yes counted in the first 5 seconds")
	}
	quick(0, "isolait request port "+port, "granted already")

	// a held folder: what changed after the question appeared is not let out
	p = agent("echo a > build/new; isolait request write build")
	user.waitFor("1 files added, 0 replaced, 0 deleted")
	ends(agent("echo b > build/later"), 0)
	answered("asks to write to /workspaces/api/build", allowKey)
	ends(p, 75, "changed after they were asked")
	if _, err := os.Stat(filepath.Join(e.proj, "build/new")); err == nil {
		t.Error("the folder was let out although it changed")
	}
	quick(1, "cd build && isolait request write .", "works in it")
	p = agent("isolait request write build")
	user.waitFor("2 files added, 0 replaced")
	answered("2 files added", allowKey)
	ends(p, 0, "granted")
	if b, _ := os.ReadFile(filepath.Join(e.proj, "build/later")); string(b) != "b\n" {
		t.Errorf("not on the host: %q", b)
	}

	for script, want := range map[string]string{
		"write .git/config":              "allow write /workspaces/api/.git/config",
		"write a.txt":                    "",
		"write /etc/passwd":              "",
		"write .isolait":                 "",
		"port 3000-3001":                 "allow port 3000-3001",
		"host '*.example.com'":           "",
		"host x.github.io":               "allow egress host:x.github.io",
		"host 10.0.0.1":                  "allow egress cidr:10.0.0.1",
		"level lan":                      "only a port, a host or write",
		"tool gh":                        "only a port, a host or write",
		"port \"$(printf '3000\\007')\"": "",
	} {
		code := 1
		if script == "write a.txt" || script == "write .isolait" { // writable in the sandbox already
			code = 0
		}
		quick(code, "isolait request "+script, want)
	}

	// a no holds; the answer can also come from another terminal
	p = agent("isolait request host docs.example.com")
	answered("asks for the host docs.example.com", refuseKey)
	ends(p, 77, "Do not ask again")
	quick(77, "isolait request host docs.example.com", "Do not ask again")
	user.type_("\x1cd")
	user.waitFor("detached")
	if out, err := e.plain("approve", "request", "--sid", sid); err == nil || !strings.Contains(out, "no question is waiting") {
		t.Errorf("%v %s", err, out)
	}
	p = agent("isolait request host more.example.com")
	for i := 0; i < 100; i++ {
		if out, _ = e.plain("status", sid); strings.Contains(out, "waiting") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	other := e.onPTY("approve", "request", "--sid", sid)
	other.waitFor("asks for the host more.example.com")
	other.type_(allowKey + "\r") // too early
	other.waitFor("Enter confirms")
	other.type_(allowKey)
	time.Sleep(200 * time.Millisecond)
	other.type_("\r")
	ends(p, 0, "granted: more.example.com")
	if code := other.exitCode(); code != 0 || !strings.Contains(other.shown.String(), "approved") {
		t.Errorf("approve request: %d %s", code, other.shown.String())
	}

	// nothing in the sandbox can answer
	p = agent("isolait request host third.example.com & sleep 1; isolait approve request; isolait approve request --no; echo answered $?; kill %1")
	p.exitCode()
	if out := p.shown.String(); !strings.Contains(out, "answered 1") {
		t.Errorf("the sandbox answered: %s", out)
	}
	quick(75, "isolait request port 9", "a short time ago") // it ended its own question, and may not ring again

	if log, _ := os.ReadFile(e.at("state/isolait/tools.log")); !strings.Contains(string(log), `"args":["port","`+port+`"],"decision":"granted"`) {
		t.Errorf("log: %s", log)
	}
	out, err = e.plain("stop", sid)
	if err != nil || !strings.Contains(out, "more.example.com") || !strings.Contains(out, port) {
		t.Errorf("the list at the end: %v %s", err, out)
	}
	for i := 0; ; i++ {
		ps, _ := exec.Command("ps", "axww", "-o", "args").Output()
		if !strings.Contains(string(ps), "_tools "+sid) {
			break
		}
		if i == 40 {
			t.Fatal("the process that asks outlives the session")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// 1.8: with agent_requests = false there is no process for it, and the agent gets the command.
func TestRequestsOff(t *testing.T) {
	e := newE2E(t)
	gitProject(t, e.proj)
	os.MkdirAll(e.at("cfg/isolait"), 0o755)
	os.WriteFile(e.at("cfg/isolait/config"), []byte("agent_requests = false\n"), 0o600)
	out, err := e.plain("start", "-d", "--no-review", "sh")
	e.requireSandbox(out, err)
	list, _ := e.plain("list")
	sid := sidRe.FindString(list)
	for script, want := range map[string]string{"isolait request port 39100": "they can type: isolait allow port 39100", "isolait whoami check port 39100": "allow port 39100"} {
		p := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", script)
		if code := p.exitCode(); code != 1 || !strings.Contains(p.shown.String(), want) || strings.Contains(p.shown.String(), "isolait request port 39100\r") {
			t.Errorf("%s: %d %s", script, code, p.shown.String())
		}
	}
	if ps, _ := exec.Command("ps", "axww", "-o", "args").Output(); strings.Contains(string(ps), "_tools "+sid) {
		t.Error("a process that nobody needs")
	}
	if out, _ := e.plain("status", sid); !strings.Contains(out, "requests    off") {
		t.Errorf("%s", out)
	}
}
