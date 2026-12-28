//go:build security

package cli

import (
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// timed-egress: grants end in a real session, and a session that is resumed does not have them.
func TestGrantsForATimeInARealSession(t *testing.T) {
	e, sid, in := toolTestbed(t, "")
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("from-the-host")) }))
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	has := func(out string, parts ...string) {
		t.Helper()
		for _, x := range parts {
			if !strings.Contains(out, x) {
				t.Errorf("no %q in %s", x, out)
			}
		}
	}
	allow := func(args ...string) string {
		t.Helper()
		return e.must(append(append([]string{"allow"}, args...), "--sid", sid)...)
	}
	over := func() { // the keeper looks every 2 seconds
		t.Helper()
		for range 150 {
			if len(e.status(sid).Timed) == 0 {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("still there: %+v", e.status(sid).Timed)
	}

	// a program that works in the folder does not keep it open
	inside := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", "cd build && echo in-there && sleep 60")
	inside.waitFor("in-there")
	has(allow("egress", "internet", "--for", "9s"), "internet: until")
	has(allow("port", port, "--for", "9s"), port+": until")
	has(allow("tool", "mytool", "--no-ask", "--for", "9s"), "mytool: until")
	has(allow("write", "build", "--yes", "--force", "--for", "9s"), "build: until", "goes on writing to the host")
	has(e.must("status", sid), "egress internet: until", "then tool", "port "+port+": until", "tool mytool: until", "write /workspaces/api/build: until")
	out, _ := in("curl -s http://127.0.0.1:" + port + "; mytool x; echo during > build/during; isolait whoami; isolait whoami --json; isolait whoami check host other.example")
	has(out, "from-the-host", "ran: x", "for a time", "from now", `"timed"`, `"until"`)
	over()
	out, _ = in("curl -s -m 5 http://127.0.0.1:" + port + " || echo no-port; echo after > build/after; for c in 'host other.example' 'port " + port + "' 'tool mytool'; do isolait whoami check $c; done")
	has(out, "no-port")
	if n := strings.Count(out, "ended at"); n != 3 {
		t.Errorf("%d of 3 say that the time is over: %s", n, out)
	}
	if _, err := os.Stat(e.proj + "/build/during"); err != nil {
		t.Error("the folder was not let out", err)
	}
	if _, err := os.Stat(e.proj + "/build/after"); err == nil {
		t.Error("written to the host after the end")
	}
	allow("write", "build", "--yes", "--force")
	has(allow("write", "build", "--for", "1h"), "open without a time limit already")
	e.must("deny", "write", "build", "--force", "--sid", sid)
	has(allow("write", "build", "--yes", "--force", "--for", "1h"), "1 hour from now")
	has(allow("write", "build", "--for", "2h"), "2 hours from now")
	allow("write", "build") // no limit any more
	if n := len(e.status(sid).Timed); n != 0 {
		t.Errorf("%d limits are left", n)
	}
	e.must("deny", "write", "build", "--force", "--sid", sid)
	if st := e.status(sid); st.Egress.Level != "tool" || len(st.Egress.Deny) != 0 || len(st.Ports) != 0 || len(st.Tools) != 0 {
		t.Errorf("after the end: %+v", st)
	}

	// neither the record, nor the list at the end, nor the saved file has them
	allow("egress", "internet", "--for", "1h")
	allow("egress", "host:short.example", "--for", "1h")
	allow("port", "40111", "--for", "1h")
	allow("tool", "mytool", "--no-ask", "--for", "1h")
	allow("port", "40100", "--save")
	has(allow("port", "40100", "--for", "1h"), "open without a time limit already")
	saved := e.must("workspace", "saved")
	end := e.must("stop", sid)
	record := e.record(sid)
	back := e.must("resume", "--sid", sid, "-d", "sh")
	has(saved, "40100")
	for name, text := range map[string]string{"saved": saved, "end": end, "record": record, "resume": back} {
		for _, x := range []string{"internet", "short.example", "40111", "mytool"} {
			if strings.Contains(text, x) {
				t.Errorf("%s has %s: %s", name, x, text)
			}
		}
	}
	if st := e.status(sid); st.Egress.Level != "tool" || len(st.Ports) != 1 || len(st.Timed) != 0 || len(st.Tools) != 0 {
		t.Errorf("resumed: %+v", st)
	}
}

func TestARequestForATimeInARealSession(t *testing.T) {
	e, sid, _ := toolTestbed(t, "")
	agent := func(script string) *onPTY { return e.onPTY("--sid", sid, "exec", "--", "sh", "-c", script) }
	user := e.onPTY("attach", sid)
	user.type_("echo the-agent\n")
	user.waitFor("the-agent")
	user.type_("\x1c:allow port 40112 --for 1h\r")
	user.waitFor("40112: until")
	time.Sleep(200 * time.Millisecond)
	user.type_(" ") // closes the result
	e.must("deny", "port", "40112", "--sid", sid)

	p := agent("isolait request egress internet --for 4s; isolait request egress internet; isolait whoami check host other.example; sleep 6; isolait whoami check host other.example; isolait request egress internet")
	user.answer("isolait allow egress internet --for 4s", allowKey)
	user.waitFor("ephemeral · 4 seconds")
	p.waitFor("It ends in 4 seconds")
	p.waitFor("granted already")
	p.waitFor("ended at")
	user.answer("isolait allow egress internet --for 15m", allowKey) // nobody said how long
	p.waitFor("It ends in 15 minutes")
	if code := p.exitCode(); code != 0 {
		t.Errorf("exit %d: %s", code, p.shown.String())
	}
	st := e.status(sid)
	if len(st.Timed) != 1 || st.Egress.Level != "internet" || time.Until(st.Timed[0].Until) > 15*time.Minute {
		t.Errorf("%+v", st.Timed)
	}
}
