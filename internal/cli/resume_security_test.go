//go:build security

package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/daemon"
)

// continue_ closes the box with the overrides, which ignores keys at first.
func (p *onPTY) continue_(key string) {
	p.waitFor("isolait session overrides")
	p.waitFor("Enter continues")
	time.Sleep(700 * time.Millisecond)
	p.type_(key)
}

func (e *e2e) must(args ...string) string {
	e.t.Helper()
	out, err := e.plain(args...)
	if err != nil {
		e.t.Fatalf("%v: %v %s", args, err, out)
	}
	return out
}

func (e *e2e) status(sid string) (st daemon.Status) {
	e.t.Helper()
	base, err := filepath.Glob(e.at("rt") + "/isolait")
	if err != nil || len(base) != 1 {
		e.t.Fatal(base, err)
	}
	st, err = daemon.Query(base[0], sid)
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

func (e *e2e) record(sid string) string {
	e.t.Helper()
	f, _ := filepath.Glob(e.at("state") + "/isolait/workspaces/*/session-" + sid + ".json")
	if len(f) != 1 {
		e.t.Fatalf("records of %s: %q", sid, f)
	}
	b, err := os.ReadFile(f[0])
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

// session-resume 2.1, 2.3, 2.4: what changed comes back, from another folder, after the user has seen it, and again.
func TestResumeBringsBackWhatChanged(t *testing.T) {
	e, sid, _ := toolTestbed(t, "")
	lib, proj := e.at("lib"), e.proj
	gitProject(t, lib)
	for _, f := range []string{lib + "/run.sh", proj + "/run.sh"} {
		os.WriteFile(f, []byte("x\n"), 0o755)
	}
	e.must("allow", "port", "40100", "--sid", sid)
	e.must("mount", lib, "--sid", sid)
	e.must("deny", "write", "/workspaces/lib/run.sh", "--sid", sid)
	e.must("deny", "write", "run.sh", "--sid", sid)
	e.must("allow", "write", "build", "--yes", "--sid", sid)
	e.must("allow", "write", ".git/hooks", "--sid", sid)
	e.must("allow", "egress", "internet", "--sid", sid)
	e.must("deny", "egress", "host:no.example", "--sid", sid)
	e.must("allow", "tool", "mytool", "--no-ask", "--sid", sid)
	want := e.status(sid)
	if out := e.must("stop", sid); !strings.Contains(out, "isolait resume --sid "+sid) {
		t.Errorf("the end does not say how to go on: %s", out)
	}
	before := e.record(sid)
	same := func(when string) {
		t.Helper()
		got := e.status(sid)
		row := func(st daemon.Status) string {
			slices.Sort(st.Guard.Guarded)
			b, _ := json.Marshal([]any{st.Egress.Level, st.Egress.Allow, st.Egress.Deny, st.Ports, st.Mounts, st.Guard, st.Tools, st.Workdir, st.Profile})
			return string(b)
		}
		if row(got) != row(want) {
			t.Errorf("%s:\n%s\nwant\n%s", when, row(got), row(want))
		}
	}

	e.proj = lib // the command is typed somewhere else
	stops := e.onPTY("resume", "--sid", sid, "sh")
	stops.continue_("\x03")
	if code := stops.exitCode(); code != 130 || !strings.Contains(e.must("list"), "no sessions running") || e.record(sid) != before {
		t.Errorf("Ctrl-C: exit %d, %s", code, e.must("list"))
	}

	user := e.onPTY("resume", "sh")
	user.waitFor("> " + sid)
	user.waitFor("egress internet, - egress no.example")
	time.Sleep(700 * time.Millisecond) // sooner, Enter is taken for one from before
	user.type_("\r")
	user.waitFor("+ tool mytool: no-ask")
	for _, w := range []string{"+ egress internet", "- egress no.example", "+ port 40100", "+ mount ", "+ write build", "- write run.sh", "- write /workspaces/lib/run.sh"} {
		user.waitFor(w)
	}
	if !strings.Contains(e.must("list"), "no sessions running") {
		t.Error("the session runs before the user has closed the box")
	}
	user.continue_("\r")
	for range 100 { // the shell is there
		if strings.Contains(e.must("list"), "attached") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	user.type_("pwd; for f in run.sh ../lib/run.sh; do echo bad >> $f || echo closed-$((1+1)); done; echo hook > .git/hooks/x && echo out > build/new && echo wrote-$((1+1))\n")
	user.waitFor("/workspaces/api")
	user.waitFor("wrote-2")
	if n := strings.Count(user.shown.String(), "closed-2"); n != 2 {
		t.Errorf("%d of 2 files are read-only: %s", n, user.shown.String())
	}
	if _, err := os.Stat(proj + "/build/new"); err != nil {
		t.Errorf("the folder that was let out is held: %v", err)
	}
	same("resumed")
	if out, err := e.plain("resume", "--sid", sid); err == nil || !strings.Contains(out, "isolait attach "+sid) {
		t.Errorf("resumed while it runs: %v %s", err, out)
	}
	e.must("stop", sid)

	out := e.must("resume", "--last", "-d", "sh")
	if !strings.Contains(out, "+ port 40100") || !strings.Contains(out, "started "+sid) {
		t.Errorf("detached: %s", out)
	}
	same("resumed twice")
	if b, _ := os.ReadFile(e.at("state") + "/isolait/tools.log"); strings.Count(string(b), `"decision":"resumed"`) != 2 {
		t.Errorf("the log: %s", b)
	}
	if strings.Contains(e.record(sid), "MADEUP") {
		t.Error("a credential is in the record")
	}
}

// session-resume 1.1, 1.2, 2.2: flags, the content of the record, a session that was killed, and two at once.
func TestResumeAfterACrash(t *testing.T) {
	e, first, _ := toolTestbed(t, "")
	e.must("stop", first)
	e.env = append(e.env, "FOO=value-of-foo")
	e.must("start", "-d", "--ro", "--env", "FOO", "--egress-deny", "no.example", "sh", "-c", "sleep 600; echo argument-of-the-agent")
	sid := sidRe.FindString(e.must("list"))
	e.must("allow", "port", "40100", "--sid", sid)
	pid := e.status(sid).PID
	syscall.Kill(pid, syscall.SIGKILL)
	for i := 0; syscall.Kill(pid, 0) == nil && i < 100; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	rec := e.record(sid)
	if strings.Contains(rec, "value-of-foo") || strings.Contains(rec, "argument-of") || !strings.Contains(rec, "FOO") || !strings.Contains(rec, "40100") {
		t.Errorf("record: %s", rec)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	started, outs := 0, ""
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := e.plain("resume", "--sid", sid, "-d", "sleep", "600")
			mu.Lock()
			defer mu.Unlock()
			if outs += out; err == nil {
				started++
			}
		}()
	}
	wg.Wait()
	if started != 1 || !strings.Contains(outs, "isolait attach "+sid) {
		t.Errorf("%d of 2 started: %s", started, outs)
	}
	for _, w := range []string{"- write", "+ variable FOO", "- egress no.example", "+ port 40100"} {
		if !strings.Contains(outs, w) {
			t.Errorf("no %q in %s", w, outs)
		}
	}
	st := e.status(sid)
	if st.Mounts[0].Mode != "ro" || len(st.Ports) != 1 || len(st.Egress.Deny) != 1 || !strings.Contains(strings.Join(st.EnvNames, " "), "FOO") {
		t.Errorf("status: %+v", st)
	}
	user := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", "touch x || echo ro-$FOO")
	user.waitFor("ro-value-of-foo")

	// nothing in the sandbox finds or resumes a session
	in := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", "isolait resume --last; echo code-$?; ls -d "+e.at("state")+" || echo no-state-$((1+1))")
	in.waitFor("no-state-2")
	if s := in.shown.String(); strings.Contains(s, "code-0") || regexp.MustCompile(`started \S+-[0-9a-f]{4}`).MatchString(s) {
		t.Errorf("resumed from inside: %s", s)
	}
}

// session-resume: the settings of today are the base, learn is not repeated, a throwaway session is not kept, and a path that leads
// elsewhere is refused.
func TestResumeWithOtherSettings(t *testing.T) {
	e, first, _ := toolTestbed(t, "ports = [40100, 40101]\n")
	e.must("stop", first)
	cfg := e.at("cfg/isolait/config")
	start := func(args ...string) string {
		t.Helper()
		e.must(append(append([]string{"start", "-d"}, args...), "sh")...)
		return sidRe.FindString(e.must("list"))
	}
	link := e.at("link")
	os.Symlink(e.proj, link)
	proj := e.proj

	sid := start()
	e.must("deny", "port", "40100", "--sid", sid)
	e.must("stop", sid)
	b, _ := os.ReadFile(cfg)
	os.WriteFile(cfg, []byte(strings.Replace(string(b), "[40100, 40101]", "[40100, 40102]", 1)), 0o600)
	if out := e.must("resume", "--last", "-d", "sh"); !strings.Contains(out, "- port 40100") {
		t.Errorf("what was closed: %s", out)
	}
	if st := e.status(sid); len(st.Ports) != 1 || st.Ports[0] != 40102 {
		t.Errorf("ports %v, want what the settings say now without what the session closed", st.Ports)
	}
	e.must("stop", sid)

	// a folder that the settings name by a symlink stays closed too
	os.Mkdir(e.at("lib"), 0o755)
	os.Symlink(e.at("lib"), e.at("lib-link"))
	b, _ = os.ReadFile(cfg)
	os.WriteFile(cfg, append([]byte("mounts = [{ path = \""+e.at("lib-link")+"\" }]\n"), b...), 0o600)
	sid = start()
	if n := len(e.status(sid).Mounts); n != 2 {
		t.Fatalf("%d mounts", n)
	}
	e.must("stop", sid)
	if out := e.must("resume", "--sid", sid, "-d", "sh"); strings.Contains(out, "differs from") {
		t.Errorf("nothing was changed: %s", out)
	}
	e.must("unmount", "lib-link", "--sid", sid)
	e.must("stop", sid)
	if out := e.must("resume", "--sid", sid, "-d", "sh"); !strings.Contains(out, "- mount ") || len(e.status(sid).Mounts) != 1 {
		t.Errorf("a closed folder came back: %s", out)
	}
	e.must("stop", sid)

	sid = start("--egress", "learn")
	e.must("stop", sid)
	if out := e.must("resume", "--sid", sid, "-d", "sh"); strings.Contains(out, "differs from") || e.status(sid).Egress.Level != "tool" {
		t.Errorf("after a recording: %s", out)
	}
	e.must("stop", sid)

	sid = start("--ephemeral")
	e.must("allow", "port", "40103", "--sid", sid)
	if out := e.must("stop", sid); !strings.Contains(out, "gone with this session") {
		t.Errorf("the end of a throwaway session: %s", out)
	}
	if out, err := e.plain("resume", "--sid", sid, "-d", "sh"); err == nil {
		t.Errorf("a throwaway session came back: %s", out)
	}

	c := exec.Command(e.bin, "start", "-d", "sh")
	c.Dir, c.Env = link, append(e.env, "PWD="+link)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	sid = sidRe.FindString(e.must("list"))
	e.must("stop", sid)
	os.Remove(link)
	os.Mkdir(e.at("other"), 0o755)
	os.Symlink(e.at("other"), link)
	if out, err := e.plain("resume", "--sid", sid, "-d", "sh"); err == nil || !strings.Contains(out, "leads to another folder") {
		t.Errorf("%s: %v %s", proj, err, out)
	}
}
