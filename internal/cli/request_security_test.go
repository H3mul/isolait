//go:build security

package cli

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
)

const (
	allowKey = "y"
	denyKey  = "\x1b[27u" // Escape, as Claude Code has the terminal send it

	allowButton = "[ Allow (y) ]"
	denyButton  = "[ Deny (n) ]"
)

var rowRe = regexp.MustCompile(`\x1b\[(\d+);1H`)

// input is what the terminal sends for a key, or for a click on a button that shows.
func (user *onPTY) input(key string) string {
	user.t.Helper()
	if !strings.HasPrefix(key, "[") {
		return key
	}
	s := user.shown.String()
	s = s[:max(strings.LastIndex(s, key), 0)]
	at := rowRe.FindAllStringSubmatchIndex(s, -1)
	if at == nil {
		user.t.Fatalf("no button %s", key)
	}
	x := at[len(at)-1]
	where := fmt.Sprintf("\x1b[<0;%d;%s", ansi.StringWidth(s[x[1]:])+1, s[x[2]:x[3]])
	return where + "M" + where + "m"
}

// answer waits for the question and answers it as soon as its keys work.
func (user *onPTY) answer(title, key string) {
	user.t.Helper()
	user.waitFor(title)
	time.Sleep(100 * time.Millisecond) // the whole box
	user.type_(user.input(key))        // too early: ignored
	n := strings.Count(user.shown.String(), "Esc denies")
	for i := 0; i < 300 && strings.Count(user.shown.String(), "Esc denies") == n; i++ {
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	user.type_(user.input(key))
}

// agent-requests: the agent asks in a real session, the user answers in its terminal, and the change holds at once.
func TestRequestsInARealSession(t *testing.T) {
	e := newE2E(t)
	home := e.at("home")
	os.MkdirAll(home, 0o755)
	e.env = append(e.env, "HOME="+home)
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
	answered := user.answer

	quick(1, "isolait whoami check port "+port, "isolait request port "+port, "say why in the chat")
	start := time.Now()
	p := agent("isolait request port " + port + " && curl -s http://127.0.0.1:" + port)
	answered("isolait allow port "+port, allowKey)
	user.waitFor("+ ports = [" + port + "]")
	ends(p, 0, "granted", "from-the-host")
	if time.Since(start) < 5*time.Second {
		t.Error("a yes counted in the first 5 seconds")
	}
	quick(0, "isolait request port "+port, "granted already")

	// popup-mouse 3.1: the same with the mouse, under the same guard; nothing in the sandbox can click
	start = time.Now()
	p = agent("printf '\\033[<0;9;28M\\033[<0;9;28m'; isolait request port 39201")
	answered("isolait allow port 39201", allowButton)
	ends(p, 0, "granted")
	if time.Since(start) < 5*time.Second {
		t.Error("a click counted in the first 5 seconds")
	}
	p = agent("isolait request port 39202")
	answered("isolait allow port 39202", denyButton)
	ends(p, 77)

	// a held folder: what changed after the question appeared is not let out
	p = agent("echo a > build/new; isolait request write build")
	user.waitFor("1 files added, 0 replaced, 0 deleted")
	ends(agent("echo b > build/later"), 0)
	answered("isolait allow write /workspaces/api/build", allowKey)
	user.waitFor("+ guard_open = [")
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
		"host '*.github.io'":             "anyone can publish",
		"egress lan":                     "isolait allow egress lan",
		"egress npm":                     "only egress safe or egress internet",
		"host 10.0.0.1":                  "allow egress cidr:10.0.0.1",
		"level lan":                      "only a port, a host, egress, write, mount or a tool",
		"tool nope":                      "REQUESTS.md",
		"tool a/b":                       "not the name of a tool",
		"mount ~/.ssh":                   "cannot be requested",
		"mount ~/nothing-there":          "cannot be requested",
		"mount ~":                        "cannot be requested",
		"mount /run --rw":                "cannot be requested",
		"port \"$(printf '3000\\007')\"": "",
	} {
		code := 1
		if script == "write a.txt" || script == "write .isolait" { // writable in the sandbox already
			code = 0
		}
		quick(code, "isolait request "+script, want)
	}

	// request-mounts: a folder and a file of the host, and what was shown is what is mounted
	lib := filepath.Join(home, "dev/my lib")
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	os.MkdirAll(lib, 0o755)
	os.WriteFile(filepath.Join(lib, "a.txt"), []byte("in-the-lib\n"), 0o644)
	os.WriteFile(filepath.Join(lib, "one.txt"), []byte("one-file\n"), 0o644)
	os.Symlink(lib, filepath.Join(home, "dev/link"))
	quick(1, "isolait whoami check path ~/dev/link", "isolait request mount "+filepath.Join(home, "dev/link"))
	p = agent("isolait request mount ~/dev/link && cat '/workspaces/my-lib/a.txt'; touch /workspaces/my-lib/x || echo read-only")
	answered("isolait mount --ro '"+lib+"/'", allowKey)
	ends(p, 0, "granted: it is /workspaces/my-lib now", "in-the-lib", "read-only")
	quick(0, "isolait request mount ~/dev/link/a.txt", "granted already: it is /workspaces/my-lib/a.txt")
	quick(1, "isolait whoami check path /workspaces/my-lib/a.txt", "isolait request mount --rw /workspaces/my-lib")
	if out, err := e.plain("unmount", "--sid", sid, "my-lib"); err != nil {
		t.Fatal(err, out)
	}
	p = agent("isolait request mount ~/dev/link/one.txt && cat /workspaces/one.txt; echo x >> /workspaces/one.txt || echo read-only")
	answered("isolait mount --ro '"+lib+"/one.txt'", allowKey)
	ends(p, 0, "one-file", "read-only")
	p = agent("isolait request mount ~/dev/link --rw && echo w > /workspaces/my-lib/w")
	user.waitFor("isolait mount --rw")
	os.Rename(lib, lib+"-old")
	os.Symlink(filepath.Join(home, ".ssh"), lib)
	answered("isolait mount --rw '"+lib+"/'", allowKey)
	ends(p, 1, "it failed")
	if out, _ := e.plain("status", sid); strings.Contains(out, ".ssh") {
		t.Errorf("mounted what a link was turned to: %s", out)
	}

	if fi, err := os.Stat("/mnt/c/Windows/Fonts"); err == nil && fi.IsDir() {
		quick(1, "isolait request mount /mnt/c/Windows/Fonts --rw", "read-only only")
	}

	// a no holds; the answer can also come from another terminal
	p = agent("isolait request host docs.example.com")
	answered("isolait allow egress host:docs.example.com", denyKey)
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
	other.waitFor("isolait --sid " + sid + " allow egress host:more.example.com")
	other.type_(allowKey) // too early
	other.waitFor("Esc denies")
	other.type_(allowKey)
	ends(p, 0, "granted: more.example.com")
	if code := other.exitCode(); code != 0 || !strings.Contains(other.shown.String(), "allowed: isolait") {
		t.Errorf("approve request: %d %s", code, other.shown.String())
	}

	// nothing in the sandbox can answer
	p = agent("isolait request host third.example.com & sleep 1; isolait approve request; isolait approve request --no; echo answered $?; kill %1")
	p.exitCode()
	if out := p.shown.String(); !strings.Contains(out, "answered 1") {
		t.Errorf("the sandbox answered: %s", out)
	}
	quick(75, "isolait request port 9", "the next 5 minutes") // it ended its own question, and may not ring again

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
	for script, want := range map[string]string{"isolait request port 39100": "they can type: isolait allow port 39100", "isolait whoami check port 39100": "allow port 39100",
		`isolait request tool acmecli 'files = ["~/x"]'`: `they can type: isolait allow tool acmecli 'files = ["~/x"]'`, "isolait whoami check tool gh": "allow tool gh",
		"isolait request egress internet": "they can type: isolait allow egress internet --for 15m", "isolait request port 39100 --for 1h": "they can type: isolait allow port 39100 --for 1h", "isolait request host https://a.example/x b.example": "they can type: isolait allow egress host:a.example host:b.example"} {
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
