//go:build security

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// redeclare-grants and answer-delay with the real binary: the user and the agent change how a folder is mounted.
func TestMountAgainCommands(t *testing.T) {
	e := newE2E(t)
	home := e.at("home")
	lib := filepath.Join(home, "dev/lib")
	os.MkdirAll(lib, 0o755)
	e.env = append(e.env, "HOME="+home)
	os.MkdirAll(e.at("cfg/isolait"), 0o755)
	os.WriteFile(e.at("cfg/isolait/config"), []byte("answer_delay = \"1s\"\negress_deny = [\"settings.example\"]\n"), 0o600)
	gitProject(t, e.proj)
	out, err := e.plain("start", "-d", "--no-review", "--ro", "sh")
	e.requireSandbox(out, err)
	if err != nil {
		t.Fatal(err, out)
	}
	sid := sidRe.FindString(out)
	do := func(want string, args ...string) {
		t.Helper()
		out, err := e.plain(append([]string{"--sid", sid}, args...)...)
		if bad := strings.HasPrefix(want, "!"); (err != nil) != bad || !strings.Contains(out, strings.TrimPrefix(want, "!")) {
			t.Errorf("%v: %v\n%s\nwant %q", args, err, out, want)
		}
	}
	agent := func(script string) *onPTY { return e.onPTY("--sid", sid, "exec", "--", "sh", "-c", script) }
	ends := func(p *onPTY, code int, want string) {
		t.Helper()
		if got := p.exitCode(); got != code || !strings.Contains(p.shown.String(), want) {
			t.Errorf("exit %d, want %d with %q: %s", got, code, want, p.shown.String())
		}
	}
	do("mounted "+lib+" at /workspaces/lib (ro)", "mount", "--ro", lib)
	do("is mounted at /workspaces/lib (ro) already", "mount", lib)

	// the agent asks for more, by the name that it knows
	user := e.onPTY("attach", sid)
	user.type_("cd /; echo the-agent\n")
	user.waitFor("the-agent")
	ends(agent("isolait request mount /workspaces/lib"), 0, "granted already")
	start := time.Now()
	p := agent("cd /; isolait request mount --rw /workspaces/lib && echo x > /workspaces/lib/w && echo wrote")
	user.answer("isolait mount --rw "+lib+"/", allowKey)
	user.waitFor("it is mounted read-only now")
	ends(p, 0, "wrote")
	if d := time.Since(start); d < time.Second || d > 4500*time.Millisecond {
		t.Errorf("answered after %v, with answer_delay = 1s", d)
	}
	ends(agent("isolait request mount --rw /workspaces/lib"), 0, "granted already")
	do("/workspaces/lib is read-only now", "mount", "--ro", "/workspaces/lib", "--save") // the user can name it so too
	do("ro = true", "workspace", "saved", e.proj)
	n := strings.Count(user.shown.String(), "it is mounted read-only now")
	p = agent("cd /; isolait request mount --rw /workspaces/lib")
	for i := 0; i < 100 && strings.Count(user.shown.String(), "it is mounted read-only now") == n; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	do("unmounted", "unmount", "lib")
	user.answer("isolait mount --rw", allowKey)
	ends(p, 75, "ask again")
	do("mounted", "mount", "--ro", lib)

	// what the agent may not ask for, it may not ask to write either; a folder that was swapped is not opened
	hidden := filepath.Join(home, ".notes")
	os.MkdirAll(hidden, 0o755)
	do("mounted", "mount", "--ro", "--as", "notes", hidden)
	ends(agent("isolait request mount --rw /workspaces/notes"), 1, "cannot be requested")
	shows := strings.Count(user.shown.String(), "it is mounted read-only now")
	p = agent("cd /; isolait request mount --rw /workspaces/lib")
	for i := 0; i < 100 && strings.Count(user.shown.String(), "it is mounted read-only now") == shows; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	os.Rename(lib, lib+"-old")
	os.MkdirAll(lib, 0o755)
	user.answer("isolait mount --rw", allowKey)
	ends(p, 75, "ask again")
	os.Remove(lib)
	os.Rename(lib+"-old", lib)

	// a folder inside a read-only mount gets a mount of its own
	os.MkdirAll(filepath.Join(lib, "sub"), 0o755)
	p = agent("cd /; isolait request mount --rw " + lib + "/sub && echo x > /workspaces/sub/w && echo wrote; echo x > /workspaces/lib/y || echo refused")
	user.answer("isolait mount --rw "+lib+"/sub/", allowKey)
	ends(p, 0, "wrote")
	do("unmounted", "unmount", "sub")

	// the session's own directory
	do("/workspaces/api is writable now", "mount", "--rw", e.proj)
	do("!no setting says", "mount", "--rw", e.proj, "--save")
	ends(agent("cd /workspaces/api && echo x > new && echo wrote; (echo x >> .git/config) 2>/dev/null || echo guarded"), 0, "wrote")

	// one rule for the others
	do("39300 is not open", "deny", "port", "39300")
	do("internet", "allow", "egress", "internet")
	do("egress safe", "allow", "egress", "safe")
	do("1 allowed", "allow", "egress", "host:a.example")
	do("2 denied", "deny", "egress", "host:a.example")
	do("!is denied", "allow", "egress", "host:a.example", "--for", "1m")
	do("1 denied", "allow", "egress", "host:a.example")
	do("2 denied", "deny", "egress", "host:*.github.io")
	do("!anyone can publish", "allow", "egress", "host:*.github.io") // it fails, so the denial stays
	do("*.github.io", "status")
	do("settings.example is denied", "allow", "egress", "host:settings.example")
	do("a.txt is writable already", "allow", "write", "a.txt", "--save")
	do("nothing was saved", "allow", "write", "a.txt", "--save")
	do("is read-only in", "deny", "write", "a.txt")
	do("is read-only already", "deny", "write", "a.txt", "--save")
	do(`guard_files = ['a.txt']`, "workspace", "saved", e.proj)
	do("is read-only already", "deny", "write", "a.txt", "--save")
	do(`guard_files = ['a.txt']`, "workspace", "saved", e.proj)

	// and all of it comes back
	do("made writable: start without --ro", "stop", sid)
	user.exitCode()
	out, err = e.plain("resume", "--sid", sid, "-d", "sh")
	if err != nil || !strings.Contains(out, "+ write · the session's folder is writable") {
		t.Fatalf("%v\n%s", err, out)
	}
	do("/workspaces/api", "status")
	ends(agent("echo y > /workspaces/api/new && echo wrote"), 0, "wrote")
	ends(agent("echo y > /workspaces/lib/w || echo refused"), 0, "refused")
	do("!is in use by", "mount", "--ro", e.proj) // by the shell
	user = e.onPTY("attach", sid)
	user.type_("cd /; echo moved-$((1+1))\n")
	user.waitFor("moved-2")
	do("/workspaces/api is read-only now", "mount", "--ro", e.proj)
	do("stopped", "stop", sid)
	out, err = e.plain("resume", "--sid", sid, "-d", "sh")
	if err != nil {
		t.Fatal(err, out)
	}
	ends(agent("echo y > /workspaces/api/new || echo refused"), 0, "refused")
	do("stopped", "stop", sid)
}

// redeclare-grants 1.3, 2.2, 2.3: what was given for a time, and what is saved.
func TestWhatIsSaidAgainWithATimeOrSaved(t *testing.T) {
	e, sid, in := toolTestbed(t, "")
	do := func(want string, args ...string) {
		t.Helper()
		if out, err := e.plain(append([]string{"--sid", sid}, args...)...); err != nil || !strings.Contains(out, want) {
			t.Errorf("%v: %v\n%s\nwant %q", args, err, out, want)
		}
	}
	lib := e.at("home/dev-lib")
	gitProject(t, lib)
	do("mounted", "mount", lib)
	do("", "deny", "write", "/workspaces/dev-lib/.git/config")
	do("", "allow", "write", "/workspaces/dev-lib/.git/config", "--for", "4s")
	do("is read-only now", "mount", "--ro", lib)
	do("is writable now", "mount", "--rw", lib)

	do("", "allow", "tool", "mytool", "--no-ask", "--for", "1m")
	do("", "allow", "tool", "mytool") // the way that had a time does not stay
	if out, _ := e.plain("status", sid); strings.Contains(out, "mytool: no-ask") {
		t.Errorf("a way for a time stayed: %s", out)
	}
	do("", "allow", "tool", "mytool", "--no-ask")
	do("", "allow", "tool", "mytool")
	if out, code := in("mytool x"); code != 0 || !strings.Contains(out, "ran: x") {
		t.Errorf("the way did not stay: %d %s", code, out)
	}

	do("", "deny", "egress", "host:s.example", "--save")
	do("egress_deny", "workspace", "saved", e.proj)
	do("", "allow", "egress", "host:s.example", "--save")
	if out, _ := e.plain("workspace", "saved", e.proj); strings.Contains(out, "egress_deny") || !strings.Contains(out, "s.example") {
		t.Errorf("the saved denial: %s", out)
	}
	time.Sleep(4 * time.Second)
	if out, _ := in("(echo x >> /workspaces/dev-lib/.git/config) 2>/dev/null || echo refused; echo y > /workspaces/dev-lib/y && echo wrote"); !strings.Contains(out, "refused") || !strings.Contains(out, "wrote") {
		t.Errorf("after the time: %s", out)
	}
	if out, _ := e.plain("status", sid); strings.Contains(out, "could not be ended") {
		t.Errorf("%s", out)
	}
}
