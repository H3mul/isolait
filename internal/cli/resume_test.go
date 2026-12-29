package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
)

func text(o opened) string {
	for _, l := range [][]string{o.Allow, o.Deny, o.Open, o.Guard} {
		slices.Sort(l)
	}
	slices.Sort(o.Ports)
	return fmt.Sprint(o.Level, o.Allow, o.Deny, o.Ports, o.Mounts, o.Open, o.Guard, o.Tools)
}

func settings() opened {
	return opened{Level: "safe", Allow: []string{"conf.example"}, Deny: []string{"bad.example"}, Ports: []int{5000, 5001},
		Mounts: []config.Mount{{Path: "/srv/a"}, {Path: "/srv/b"}}, Open: []string{"/workspaces/api/dist"}, Tools: map[string]string{"gh": "ask", "ssh": "ask"}}
}

// session-resume 1.2, 1.3: what a session changed is put on the settings of today, as often as it is resumed.
func TestChangesComeBackAtEachResume(t *testing.T) {
	end := opened{Level: "internet", Allow: []string{"conf.example", "mine.example"}, Deny: []string{"bad.example", "no.example"}, Ports: []int{5001, 3000},
		Mounts: []config.Mount{{Path: "/srv/a", RO: true}, {Path: "/srv/c"}}, Open: []string{"/workspaces/api/build"}, Guard: []string{"/workspaces/api/run.sh"},
		Tools: map[string]string{"gh": "direct", "kube": "no-ask"}}
	c := changes{Workdir: "/x/api", Start: settings(), End: end}
	today := settings()
	for i := range 3 {
		now := again(c.Start, c.End, today)
		if text(now) != text(end) {
			t.Fatalf("resume %d: %s\nwant %s", i, text(now), text(end))
		}
		c.Start, c.End = undo(c, now), now
		if text(c.Start) != text(settings()) {
			t.Fatalf("resume %d is compared with %s", i, text(c.Start))
		}
	}

	// the settings changed: what they took away is not brought back by the session, what they add is there
	today = opened{Level: "tool", Allow: []string{"new.example"}, Deny: []string{"mine.example"}, Ports: []int{5000, 7000}, Tools: map[string]string{"ssh": "ask", "new": "ask"}}
	now := again(c.Start, c.End, today)
	want := opened{Level: "internet", Allow: []string{"new.example"}, Deny: []string{"mine.example", "no.example"}, Ports: []int{7000, 3000},
		Mounts: []config.Mount{{Path: "/srv/a", RO: true}, {Path: "/srv/c"}}, Open: []string{"/workspaces/api/build"}, Guard: []string{"/workspaces/api/run.sh"},
		Tools: map[string]string{"gh": "direct", "kube": "no-ask", "new": "ask"}}
	if text(now) != text(want) {
		t.Errorf("other settings: %s\nwant %s", text(now), text(want))
	}
	if same := again(settings(), settings(), today); text(same) != text(today) {
		t.Errorf("no change: %s", text(same))
	}

	// a denial that the session lifted stays, because the settings still say it
	lifted := settings()
	lifted.Deny, lifted.Allow = nil, append(lifted.Allow, "bad.example")
	if now := again(settings(), lifted, settings()); !slices.Contains(now.Deny, "bad.example") || slices.Contains(now.Allow, "bad.example") {
		t.Errorf("a denied host came back: %s", text(now))
	}
}

// A folder that the settings name by a symlink, or with its own name, is the one that the session has.
func TestMountsAreComparedAsTheyAreMounted(t *testing.T) {
	dir := t.TempDir()
	lib, link, file := dir+"/lib", dir+"/link", dir+"/file"
	os.Mkdir(lib, 0o755)
	os.Symlink(lib, link)
	os.WriteFile(file, nil, 0o644)
	o := openedBy(config.Config{Mounts: []config.Mount{{Path: link}, {Path: lib, As: "lib"}, {Path: file}, {Path: dir + "/gone", As: "x"}}}, config.EgressConfig{}, nil, "/x/api")
	want := []config.Mount{{Path: lib, As: "link"}, {Path: lib}, {Path: file, RO: true}, {Path: dir + "/gone", As: "x"}}
	if !slices.Equal(o.Mounts, want) {
		t.Errorf("%+v", o.Mounts)
	}
	closed := again(opened{Mounts: want[:1]}, opened{}, opened{Mounts: want[:1]})
	if len(closed.Mounts) != 0 {
		t.Errorf("came back: %+v", closed.Mounts)
	}
}

func TestLevelOfAResumedSession(t *testing.T) {
	for _, c := range [][4]string{ // at the start, at the end, in the settings now, wanted
		{"tool", "internet", "tool", "internet"}, {"safe", "internet", "tool", "internet"}, {"tool", "safe", "internet", "internet"},
		{"internet", "tool", "internet", "tool"}, {"internet", "safe", "tool", "tool"}, {"safe", "safe", "tool", "tool"}, {"safe", "safe", "lan", "lan"},
	} {
		if got := again(opened{Level: c[0]}, opened{Level: c[1]}, opened{Level: c[2]}).Level; got != c[3] {
			t.Errorf("%q: %s", c, got)
		}
	}
}

func TestGuardOfAResumedSession(t *testing.T) {
	c := changes{Start: opened{Open: []string{"/workspaces/api/dist", "/workspaces/lib/dist"}}, End: opened{Open: []string{"/workspaces/api/build"}, Guard: []string{"/workspaces/lib/run.sh"}}}
	var api, lib daemon.Hold
	changedIn(c, c.End, "api", &api)
	changedIn(c, c.End, "lib", &lib)
	if s := fmt.Sprint(api.Open, api.Shut, api.Guard, lib.Open, lib.Shut, lib.Guard); s != "[build] [dist] [] [] [dist] [run.sh]" {
		t.Error(s)
	}
}

func TestDifferenceInWords(t *testing.T) {
	is := settings()
	is.Level, is.Allow, is.Deny, is.Ports = "internet", []string{"x.example"}, []string{"bad.example", "conf.example"}, []int{3000, 3001, 5000}
	is.Mounts, is.Open, is.Guard = []config.Mount{{Path: "/home/me/lib", RO: true}, {Path: "/srv/a"}}, []string{"/workspaces/api/build"}, []string{"/workspaces/api/run.sh"}
	is.Tools = map[string]string{"gh": "direct", "kube": "no-ask"}
	got := strings.Join(difference(settings(), is, "/x/api", "/home/me"), "\n")
	want := `+ egress internet
+ egress x.example
- egress conf.example · denied
+ port 3000-3001
- port 5001
+ mount ~/lib · read-only
- mount /srv/b
+ write build · on this machine, with what is held in it
- write dist
- write run.sh
+ tool gh: direct · gives the agent the credential
+ tool kube: no-ask · runs without a question
- tool ssh`
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if d := difference(settings(), settings(), "/x/api", ""); d != nil {
		t.Errorf("no difference: %q", d)
	}
	ro := settings()
	ro.RO = true
	if a, b := difference(settings(), ro, "/x/api", ""), difference(ro, settings(), "/x/api", ""); len(a) != 1 || a[0] != "- write · the session's folder is read-only" || len(b) != 1 || b[0] != "+ write · the session's folder is writable" {
		t.Errorf("the session's folder: %q, %q", a, b)
	}
	// redeclare-grants 1.4: a change of the mode comes back, whatever the start said
	if !again(settings(), ro, settings()).RO || again(ro, settings(), ro).RO || !again(ro, ro, ro).RO {
		t.Error("the mode of the session's folder does not come back as it was at the end")
	}
	flags := flagLines(config.Config{}, config.Config{InheritEnv: true, InheritPath: true, AllowUserns: true, Env: []string{"FOO"}, Egress: config.EgressConfig{Providers: []config.ProviderUse{{Name: "npm"}}}}, "main", "work")
	if s := strings.Join(flags, "\n"); len(flags) != 6 || !strings.Contains(s, "profile work") || !strings.Contains(s, "FOO") || !strings.Contains(s, "npm") {
		t.Errorf("flags: %s", s)
	}
}

// session-resume 1.1: which sessions can be resumed, from where, and for how long.
func TestEndedSessions(t *testing.T) {
	d, base := testDeps(t)
	p, _ := d.paths()
	a, b, gone, moved := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b"), filepath.Join(t.TempDir(), "gone"), filepath.Join(t.TempDir(), "moved")
	for _, dir := range []string{a, b, gone} {
		os.Mkdir(dir, 0o755)
	}
	os.Symlink(a, moved)
	note := func(dir, id string, age time.Duration, c changes) {
		t.Helper()
		c.Workdir = dir
		if err := noteStart(p, id, c); err != nil {
			t.Fatal(err)
		}
		f, _ := changesFile(p, dir, id)
		os.Chtimes(f, time.Now().Add(-age), time.Now().Add(-age))
	}
	note(a, "a-0001", time.Hour, changes{Program: "claude"})
	note(b, "b-0002", time.Minute, changes{Program: "bash"})
	note(a, "a-0003", time.Second, changes{Throwaway: true})
	note(gone, "gone-0004", 2*time.Hour, changes{})
	note(moved, "moved-0005", 3*time.Hour, changes{})
	note(b, "b-0006", 31*24*time.Hour, changes{})
	os.Remove(gone)
	os.Remove(moved)
	os.Symlink(b, moved)
	dropOldRecords(p, base)
	all, _, err := endedSessions(p, base)
	var got []string
	for _, e := range all {
		got = append(got, e.id+" "+e.why)
	}
	if want := []string{"b-0002 ", "a-0001 ", "gone-0004 its folder is gone", "moved-0005 its path leads to another folder now"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("%v %q", err, got)
	}
	if !hasRecord(p, "a-0001") || hasRecord(p, "b-0006") || hasRecord(p, "a-9999") {
		t.Error("wrong records")
	}
	if l := takeUnsaved(p, a, "a-0003"); l != nil || hasRecord(p, "a-0003") {
		t.Errorf("the record of a throwaway session is still there: %q", l)
	}

	for want, args := range map[string][]string{"--sid ID or --last": {}, "cannot be resumed: its folder is gone": {"--sid", "gone-0004"}, "leads to another folder": {"--sid", "moved-0005"}, "no session x-0001": {"--sid", "x-0001"}, "use one": {"--sid", "a-0001", "--last"}} {
		root := rootWith(d)
		var out strings.Builder
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetIn(strings.NewReader(""))
		root.SetArgs(append([]string{"resume"}, args...))
		if err := root.Execute(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", args, err, want)
		}
		if len(args) == 0 && (!strings.Contains(out.String(), "a-0001") || !strings.Contains(out.String(), "claude")) {
			t.Errorf("the sessions are not listed: %s", out.String())
		}
	}
}

// The list at the end is shown once, and the record stays; two changes at once are both kept.
func TestTheRecordStays(t *testing.T) {
	p, proj, _, _ := savedBed(t, "", "")
	noteStart(p, "api-0a1b", changes{Workdir: proj, Start: opened{Level: "tool"}, End: opened{Level: "tool", Ports: []int{3000}}})
	if l := strings.Join(takeUnsaved(p, proj, "api-0a1b"), "\n"); !strings.Contains(l, "isolait resume --sid api-0a1b") || !strings.Contains(l, "3000") || strings.Contains(l, "gone") {
		t.Errorf("list: %s", l)
	}
	if l := takeUnsaved(p, proj, "api-0a1b"); l != nil || !hasRecord(p, "api-0a1b") {
		t.Errorf("shown again, or the record is gone: %q", l)
	}
	file, _ := changesFile(p, proj, "api-0a1b")
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock, err := lockChanges(file)
			if err != nil {
				t.Error(err)
				return
			}
			defer unlock()
			c, _ := readChanges(file)
			c.End.Ports = append(c.End.Ports, 4000+i)
			writeChanges(file, c)
		}()
	}
	wg.Wait()
	if c, _ := readChanges(file); len(c.End.Ports) != 21 {
		t.Errorf("changes were lost: %v", c.End.Ports)
	}
}
