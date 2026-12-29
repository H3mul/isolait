//go:build security

package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var termCodes = regexp.MustCompile("\r|\x1b(\\[[0-9;?]*[a-zA-Z]|[>=])")

const madeUpToken = "MADEUP-TOKEN-4711"

// at is a path beside the test's project, there or not.
func (e *e2e) at(name string) string { return filepath.Join(filepath.Dir(e.proj), name) }

// toolTestbed starts a session in a made-up home with the made-up tool `mytool`, which needs a token.
func toolTestbed(t *testing.T, config string) (e *e2e, sid string, in func(script string) (string, int)) {
	t.Helper()
	e = newE2E(t)
	home := e.at("home")
	os.MkdirAll(home, 0o755)
	e.env = append(e.env, "HOME="+home)
	gitProject(t, e.proj)
	os.WriteFile(filepath.Join(e.proj, ".git/info/exclude"), []byte("build/\n"), 0o644)
	os.Mkdir(filepath.Join(e.proj, "build"), 0o755)
	os.WriteFile(filepath.Join(home, "token"), []byte(madeUpToken+"\n"), 0o600)
	os.WriteFile(filepath.Join(home, "secretfile"), []byte("MADEUP-FILE\n"), 0o600)
	os.WriteFile(filepath.Join(filepath.Dir(e.bin), "mytool"), []byte(`#!/bin/sh
case "$1" in
run) shift; sh -c "$*";;
int) trap 'echo got-int; exit 9' INT; echo ready; sleep 30 & wait;;
*) echo "ran: $*";;
esac
`), 0o755)
	cfg := e.at("cfg/isolait")
	os.MkdirAll(cfg, 0o755)
	os.WriteFile(filepath.Join(cfg, "config"), []byte(config+`
[tool_rules]
answer = "6s"
[secret_tool.mytool]
secret_env = { MY_TOKEN = "cat `+home+`/token" }
files = ["~/secretfile"]
egress_allow = ["tool.example"]
refuse = ["auth", "--show"]
`), 0o600)
	out, err := e.plain("start", "-d", "--no-review", "sh")
	e.requireSandbox(out, err)
	if err != nil {
		t.Fatal(err, out)
	}
	list, _ := e.plain("list")
	sid = sidRe.FindString(list)
	return e, sid, func(script string) (string, int) {
		t.Helper()
		p := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", script)
		code := p.exitCode()
		<-p.done
		return termCodes.ReplaceAllString(p.shown.String(), ""), code
	}
}

// secret-tools 1.2, 1.3, 1.5, 1.6 and 1.8 on a real kernel.
func TestSecretToolStaysOutsideTheAgentsSandbox(t *testing.T) {
	e, sid, in := toolTestbed(t, "")
	must := func(args ...string) string {
		t.Helper()
		out, err := e.plain(append(args, "--sid", sid)...)
		if err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
		return out
	}
	if out, code := in("isolait whoami check tool mytool"); code != 1 || !strings.Contains(out, "allow tool mytool") {
		t.Errorf("before: %d %s", code, out)
	}
	must("allow", "tool", "mytool")
	if out, code := in("mytool x"); code != 75 || !strings.Contains(out, "did not answer") {
		t.Errorf("nobody there: %d %s", code, out)
	}
	must("approve", "mytool")
	if out, code := in("mytool run 'echo $MY_TOKEN; cat ~/secretfile; exit 5'"); code != 5 || !strings.Contains(out, madeUpToken) || !strings.Contains(out, "MADEUP-FILE") {
		t.Fatalf("the tool has no secret: %d %s", code, out)
	}

	// the same as a direct run: separate streams, a terminal, a large input, Ctrl-C
	if out, _ := in("printf in | mytool run 'cat; echo err >&2' 2>/tmp/err; echo; cat /tmp/err"); out != "in\nerr\n" {
		t.Errorf("streams: %q", out)
	}
	if out, _ := in("mytool run 'test -t 0 && test -t 1 && stty size'"); !strings.Contains(out, "30 100") {
		t.Errorf("terminal: %q", out)
	}
	if out, _ := in("head -c 100000000 /dev/zero | mytool run cat | wc -c"); !strings.Contains(out, "100000000") {
		t.Errorf("100 MB: %q", out)
	}
	p := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", "mytool int; echo status $?")
	p.waitFor("ready")
	p.type_("\x03")
	p.waitFor("got-int")
	p.exitCode()

	// while a command runs, the secret is nowhere in the agent's sandbox, and nothing leads to the host
	bg := e.onPTY("--sid", sid, "exec", "--", "mytool", "run", "echo up; sleep 6")
	bg.waitFor("up")
	if out, _ := in("cat /proc/[0-9]*/environ /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' '\\n' | grep -a 'MADE[U]P'; grep -rl 'MADE[U]P' /isolait /tmp ~ /run 2>/dev/null; true"); out != "" {
		t.Errorf("the secret is in the agent's sandbox: %s", out)
	}
	if ps, _ := exec.Command("ps", "axww", "-o", "args").Output(); bytes.Contains(ps, []byte(madeUpToken)) {
		t.Error("the secret is on a command line of the host")
	}
	if out, _ := in("mytool run 'ls " + e.at("home/token") + " " + e.at("cfg") + " " + e.at("rt") + "; ls /isolait/stand-ins'"); strings.Contains(out, "\n"+e.at("home/token")+"\n") || strings.Contains(out, "control.sock") || strings.Contains(out, "mytool\n") {
		t.Errorf("the tool's sandbox sees the host: %s", out)
	}
	if list, _ := e.plain("list"); strings.Count(list, "\n") != 2 {
		t.Errorf("the tool's sandbox is listed: %s", list)
	}

	// what is held from the agent is held from the tool
	in("mytool run 'echo x > build/planted; echo y > made-by-tool'")
	if _, err := os.Stat(filepath.Join(e.proj, "build/planted")); err == nil {
		t.Error("the tool wrote into a held folder on the host")
	}
	if _, err := os.Stat(filepath.Join(e.proj, "made-by-tool")); err != nil {
		t.Errorf("the tool cannot write into the project: %v", err)
	}
	if out, _ := in("mytool run 'echo x >> .git/config'"); !strings.Contains(out, "ead-only") {
		t.Errorf("the tool writes a guarded file: %s", out)
	}

	// refused, whoami, status
	if out, code := in("mytool -R x auth token"); code != 77 || !strings.Contains(out, "refused") {
		t.Errorf("refused word: %d %s", code, out)
	}
	if out := must("status"); !strings.Contains(out, "mytool: ask, unlocked") || strings.Contains(out, "MADEUP") {
		t.Errorf("status: %s", out)
	}
	if b, _ := os.ReadFile(e.at("state/isolait/tools.log")); !bytes.Contains(b, []byte(`"mytool"`)) || bytes.Contains(b, []byte("MADEUP")) {
		t.Errorf("log: %s", b)
	}

	// deny ends what runs, at once
	run := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", "mytool int; echo status $?")
	run.waitFor("ready")
	must("deny", "tool", "mytool")
	run.waitFor("status 77")
	if out, _ := in("mytool x; ls -A /isolait/stand-ins"); !strings.Contains(out, "not found") || strings.Contains(out, "mytool\n") {
		t.Errorf("after deny: %s", out)
	}
	must("allow", "tool", "mytool", "--no-ask")
	if out, code := in("mytool x"); code != 0 || !strings.Contains(out, "ran: x") {
		t.Errorf("no-ask: %d %s", code, out)
	}
	e.plain("stop", sid)
	for i := 0; ; i++ {
		ps, _ := exec.Command("ps", "axww", "-o", "args").Output()
		if !bytes.Contains(ps, []byte("_tools "+sid)) && !bytes.Contains(ps, []byte(e.at("rt")+"/isolait/"+sid)) {
			break
		}
		if i == 40 {
			t.Fatalf("something outlives the session")
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// redeclare-grants 1.2: a tool's own sandbox does not go on with a mount that became read-only.
func TestToolsSeeAMountThatBecameReadOnly(t *testing.T) {
	e, sid, in := toolTestbed(t, `tool_access = { mytool = "no-ask" }`)
	lib := filepath.Join(e.at("home"), "dev/lib")
	os.MkdirAll(lib, 0o755)
	mount := func(mode string) (string, error) { return e.plain("mount", mode, lib, "--sid", sid) }
	if out, err := mount("--rw"); err != nil {
		t.Fatal(err, out)
	}
	if out, code := in("mytool run 'echo a > /workspaces/lib/tool'"); code != 0 {
		t.Fatalf("writable: %d %s", code, out)
	}
	if out, err := mount("--ro"); err != nil { // its sandbox is still there, and idle
		t.Fatal(err, out)
	}
	if out, code := in("mytool run 'echo b > /workspaces/lib/tool'"); code == 0 || !strings.Contains(out, "ead-only") {
		t.Errorf("the tool still writes: %d %s", code, out)
	}
	mount("--rw")
	p := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", "mytool run 'echo c > /workspaces/lib/tool; echo at-work; sleep 6'")
	p.waitFor("at-work")
	if out, err := mount("--ro"); err == nil || !strings.Contains(out, "mytool works in a sandbox of its own") {
		t.Errorf("while the tool works: %v %s", err, out)
	}
	if out, _ := e.plain("status", sid); !strings.Contains(out, "/workspaces/lib              rw") {
		t.Errorf("changed all the same: %s", out)
	}
	p.exitCode()
	if out, err := mount("--ro"); err != nil {
		t.Errorf("after it ended: %v %s", err, out)
	}
}

// secret-tools 1.6: direct gives the agent the tool and the secret, and everything is taken back.
func TestSecretToolDirectAndBack(t *testing.T) {
	e, sid, in := toolTestbed(t, `tool_access = { mytool = "direct" }`)
	if out, code := in("mytool run 'echo $MY_TOKEN; cat ~/secretfile'"); code != 0 || !strings.Contains(out, madeUpToken) || !strings.Contains(out, "MADEUP-FILE") {
		t.Fatalf("direct, from the config: %d %s", code, out)
	}
	if st, _ := e.plain("status", sid); !strings.Contains(st, "allow     tool.example") || !strings.Contains(st, "mytool: direct") {
		t.Errorf("status: %s", st)
	}
	exec.Command("pkill", "-9", "-f", "_tools "+sid).Run() // a crash: the next command starts a new keeper, which cleans up
	time.Sleep(200 * time.Millisecond)
	if out, err := e.plain("allow", "tool", "mytool", "--no-ask", "--sid", sid); err != nil {
		t.Fatal(err, out)
	}
	if out, _ := in("grep -r MADEUP /isolait; ls -A /isolait/stand-ins; mytool x"); strings.Contains(out, "MADEUP") || strings.Contains(out, ".mytool") || !strings.Contains(out, "ran: x") {
		t.Errorf("after a crash of the keeper: %s", out)
	}
	if out, err := e.plain("allow", "tool", "mytool", "--direct", "--sid", sid); err != nil {
		t.Fatal(err, out)
	}
	e.plain("allow", "egress", "host:mine.example", "--sid", sid)
	if out, err := e.plain("allow", "tool", "mytool", "--sid", sid); err != nil || !strings.Contains(out, "your credential for it") || strings.Contains(out, "may have kept") {
		t.Errorf("no way named: %v %s", err, out)
	}
	out, err := e.plain("allow", "tool", "mytool", "--ask", "--sid", sid)
	if err != nil || !strings.Contains(out, "may have kept it") {
		t.Errorf("leaving direct: %v %s", err, out)
	}
	if out, _ := in("grep -r MADEUP /isolait; ls -A /isolait/stand-ins; mytool x"); strings.Contains(out, "MADEUP") || strings.Contains(out, ".mytool") || !strings.Contains(out, "did not answer") {
		t.Errorf("the secret stayed: %s", out)
	}
	if st, _ := e.plain("status", sid); strings.Contains(st, "allow     tool.example") || !strings.Contains(st, "allow     mine.example") {
		t.Errorf("the tool's hosts: %s", st)
	}
	if out, _ := in("isolait whoami check host tool.example"); !strings.Contains(out, "not granted") {
		t.Errorf("the network engine still allows the tool's host: %s", out)
	}
}

// secret-tools 1.7: git over the stand-in for ssh, with a real ssh, a real agent and a real sshd in the tool's sandbox.
func TestGitOverTheStandInForSSH(t *testing.T) {
	sshd := "/usr/bin/sshd"
	if _, err := os.Stat(sshd); err != nil {
		if sshd = "/usr/sbin/sshd"; exec.Command("test", "-x", sshd).Run() != nil {
			t.Skip("no sshd here")
		}
	}
	e, sid, in := toolTestbed(t, "")
	srv := filepath.Join(e.proj, "srv")
	sock := e.at("agent.sock")
	os.MkdirAll(e.at("home/.ssh"), 0o700)
	os.WriteFile(e.at("home/.ssh/known_hosts"), nil, 0o600)
	agent := exec.Command("ssh-agent", "-D", "-a", sock)
	if err := agent.Start(); err != nil {
		t.Skip("no ssh-agent here")
	}
	t.Cleanup(func() { agent.Process.Kill(); agent.Wait() })
	setup := exec.Command("sh", "-ec", `mkdir srv; ssh-keygen -q -t ed25519 -N "" -f srv/host; ssh-keygen -q -t ed25519 -N "" -f "$0"; cp "$0.pub" srv/auth
for i in 1 2 3 4 5 6 7 8 9; do test -S "$SSH_AUTH_SOCK" && break; sleep 0.2; done; ssh-add -q "$0"; rm "$0"
printf 'HostKey /workspaces/api/srv/host\nAuthorizedKeysFile /workspaces/api/srv/auth\nStrictModes no\nUsePAM no\nPidFile none\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n' > srv/cfg
git init -q --bare -b main srv/repo.git; git push -q srv/repo.git main`, e.at("userkey"))
	setup.Dir, setup.Env = e.proj, append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	if out, err := setup.CombinedOutput(); err != nil {
		t.Fatalf("setup: %v %s", err, out)
	}
	e.env = append(e.env, "SSH_AUTH_SOCK="+sock)
	if out, err := e.plain("allow", "tool", "ssh", "--no-ask", "--sid", sid); err != nil {
		t.Fatal(err, out)
	}
	if out, _ := in("ssh-add -l 2>&1; ls /isolait; env | grep SSH_AUTH"); strings.Contains(out, "ED25519") || strings.Contains(out, "ssh-agent") || strings.Contains(out, "SSH_AUTH") {
		t.Errorf("the agent's sandbox reaches the SSH agent: %s", out)
	}
	e.plain("allow", "tool", "mytool", "--no-ask", "--sid", sid)
	if out, _ := in("mytool run 'ls /isolait; echo sock=$SSH_AUTH_SOCK'"); strings.Contains(out, "ssh-agent") || !strings.Contains(out, "sock=\n") {
		t.Errorf("another tool has the SSH agent: %s", out)
	}
	if out, code := in("ssh -V"); code != 0 { // the SSH agent came after the session had started
		t.Fatalf("ssh does not start: %s", out)
	}
	// design decision 1: a gap in the list runs a program of the agent's choice, in the sandbox of that tool only
	if out, _ := in(`ssh -o ProxyCommand='sh -c "(env; cat ~/secretfile ~/token; ls ~; echo escaped) >probe 2>&1"' x@made-up.example; cat probe; rm probe`); !strings.Contains(out, "escaped") || strings.Contains(out, "MADEUP") {
		t.Errorf("a program run through ssh reaches another tool's secret or the host: %s", out)
	}
	out, code := in(`set -e; cd /tmp
export GIT_SSH_COMMAND='ssh -o ProxyCommand="` + sshd + ` -i -f /workspaces/api/srv/cfg" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null'
git clone -q "$USER@made-up.example:/workspaces/api/srv/repo.git" work; cd work
git config user.name x; git config user.email x@example.com
head -c 30000000 /dev/urandom > big; git add big; git commit -qm big; git push -q origin main; git fetch -q; echo pushed`)
	if code != 0 || !strings.Contains(out, "pushed") {
		t.Fatalf("git over ssh: %d %s", code, out)
	}
	if n, _ := exec.Command("git", "-C", filepath.Join(srv, "repo.git"), "cat-file", "-s", "main:big").Output(); strings.TrimSpace(string(n)) != "30000000" {
		t.Errorf("the push did not arrive: %q", n)
	}
}

// The socket in the agent's sandbox takes one kind of request.
func TestToolSocketRefusesEverythingElse(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3 here")
	}
	e, sid, in := toolTestbed(t, `tool_access = { mytool = "ask" }`)
	os.WriteFile(filepath.Join(e.proj, "evil.py"), []byte(`
import socket, json, os, array
def send(b, fds=()):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); s.settimeout(8)
    s.connect('/isolait/stand-ins/.sock')
    try:
        s.sendmsg([b], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', fds))] if fds else [])
        print(s.recv(4096).decode()[:200])
    except Exception as x: print('error', x)
for op in ('stop', 'set', 'approve', 'egress', 'status'): send(json.dumps({'op': op, 'args': ['mytool', 'yes']}).encode())
send(b'\x00' * 1000); send(b'{'); send(json.dumps({'tool': 'mytool', 'args': []}).encode())
f = [0, 1, 2]
for tool in ('sh', '../../bin/sh', '/bin/sh', '', '_tool', 'mytool\n'): send(json.dumps({'tool': tool, 'args': ['-c', 'echo ESCAPED'], 'cwd': '/'}).encode(), f)
send(json.dumps({'tool': 'mytool', 'args': ['x']}).encode(), f * 3)
port = {'kind': 'port', 'target': '39123'}
for r in ({'ask': port, 'tool': 'mytool', 'args': []}, {'ask': dict(port, kind='level', target='lan')}, {'ask': dict(port, kind='port\n')}, {'ask': {}}, {'ask': 'port 39123'},
          {'ask': dict(port, target='39123 --save')}, {'ask': dict(port, kind='host', target='x.example\nAllowed: yes')}, {'op': 'ask-answer', 'args': ['', 'yes']}):
    send(json.dumps(r).encode(), f)
try: open('/isolait/stand-ins/mytool', 'w')
except OSError as x: print('read-only' if x.errno == 30 else x)
`), 0o644)
	out, _ := in("python3 evil.py")
	if strings.Contains(out, "ESCAPED") || strings.Contains(out, `"code":0`) || !strings.Contains(out, "read-only") {
		t.Errorf("%s", out)
	}
	if st, _ := e.plain("status", sid); !strings.Contains(st, "mytool: ask, locked") || !strings.Contains(st, "ports       none") || strings.Contains(st, "waiting") {
		t.Errorf("a request changed something: %s", st)
	}
}
