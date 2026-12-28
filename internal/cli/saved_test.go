package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/trust"
)

// savedBed is a project with a global config and a policy file.
func savedBed(t *testing.T, global, policy string) (p config.Paths, proj, file string, load func() config.Grants) {
	t.Helper()
	root, _ := filepath.EvalSymlinks(t.TempDir())
	p = config.Paths{GlobalDir: root + "/cfg", StateDir: root + "/state"}
	proj = root + "/api"
	os.MkdirAll(proj, 0o755)
	file, _, _ = config.PolicyPath(p.GlobalDir, proj)
	os.MkdirAll(filepath.Dir(file), 0o755)
	os.WriteFile(p.GlobalDir+"/config", []byte(global), 0o600)
	os.WriteFile(file, []byte("# mine\n"+config.Line("path", proj)+"\n"+policy), 0o644)
	return p, proj, file, func() config.Grants {
		t.Helper()
		res, err := config.Load(p, proj, config.Layer{}, trust.Open(p.StateDir))
		if err != nil {
			t.Fatal(err)
		}
		g, err := res.Grants()
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
}

func save(t *testing.T, p config.Paths, proj string, f func(*config.Saved, config.Grants)) {
	t.Helper()
	tr := trust.Open(p.StateDir)
	res, err := config.LoadUnsaved(p, proj, tr)
	if err != nil {
		t.Fatal(err)
	}
	others, _ := res.Grants()
	if _, err := config.UpdateSaved(p, proj, tr, func(s *config.Saved) { f(s, others) }); err != nil {
		t.Fatal(err)
	}
}

const everyKey = `ports = [3000, 3001]
egress_allow = ["mine.example"]
mounts = [{ path = "/srv/lib", ro = true }]
guard_open = [".envrc"]
tool_access = { gh = "ask" }
`

// saved-changes 1.2: each change holds at the next start, and the opposite one takes it back, whoever granted it.
func TestSaveAndTakeBack(t *testing.T) {
	for _, c := range []struct {
		name     string
		do, undo func(*config.Saved, config.Grants)
		is       func(config.Grants) bool
	}{
		{"port", func(s *config.Saved, o config.Grants) { savePorts(s, o, []int{4000, 4001, 4002}, true) }, func(s *config.Saved, o config.Grants) { savePorts(s, o, []int{4000, 4001, 4002}, false) },
			func(g config.Grants) bool { return slices.Contains(g.Ports, 4001) }},
		{"host", func(s *config.Saved, o config.Grants) { saveAllow(s, o, "a.example") }, func(s *config.Saved, o config.Grants) { saveDeny(s, o, "a.example", false) },
			func(g config.Grants) bool { return slices.Contains(g.Allow, "a.example") }},
		{"level", func(s *config.Saved, o config.Grants) { saveLevel(s, o, "safe") }, func(s *config.Saved, o config.Grants) { saveLevel(s, o, "tool") },
			func(g config.Grants) bool { return g.Level == "safe" }},
		{"directory", func(s *config.Saved, o config.Grants) { saveMount(s, o, config.Mount{Path: "/srv/x", As: "y"}, true) }, func(s *config.Saved, o config.Grants) { saveMount(s, o, config.Mount{Path: "/srv/x"}, false) },
			func(g config.Grants) bool { return slices.Contains(g.Mounts, config.Mount{Path: "/srv/x", As: "y"}) }},
		{"write", func(s *config.Saved, o config.Grants) { saveWrite(s, o, "dist", true, false) }, func(s *config.Saved, o config.Grants) { saveWrite(s, o, "dist", false, false) },
			func(g config.Grants) bool { return slices.Contains(g.GuardOpen, "dist") }},
		{"guard", func(s *config.Saved, o config.Grants) { saveWrite(s, o, "run.sh", false, true) }, func(s *config.Saved, o config.Grants) { saveWrite(s, o, "run.sh", true, false) },
			func(g config.Grants) bool { return slices.Contains(g.GuardFiles, "run.sh") }},
		{"tool", func(s *config.Saved, o config.Grants) { saveTool(s, o, "ssh", "no-ask") }, func(s *config.Saved, o config.Grants) { saveTool(s, o, "ssh", "off") },
			func(g config.Grants) bool { return g.Tools["ssh"] == "no-ask" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, proj, file, load := savedBed(t, "", everyKey)
			mine, _ := os.ReadFile(file)
			start := load()
			save(t, p, proj, c.do)
			if !c.is(load()) {
				t.Errorf("not there at the next start: %+v", load())
			}
			save(t, p, proj, c.do) // twice is the same
			save(t, p, proj, c.undo)
			if g := load(); !reflect.DeepEqual(g, start) {
				t.Errorf("not taken back: %+v, want %+v", g, start)
			}
			if s, err := config.ReadSaved(p.GlobalDir, proj); s != nil || err != nil {
				t.Errorf("something is left: %+v %v", s, err)
			}
			if b, _ := os.ReadFile(file); string(b) != string(mine) {
				t.Error("the user's own file changed")
			}
		})
	}
	t.Run("granted by another file", func(t *testing.T) {
		p, proj, _, load := savedBed(t, "egress_providers = [\"github\"]\n", everyKey)
		save(t, p, proj, func(s *config.Saved, o config.Grants) {
			savePorts(s, o, []int{3000}, false)
			saveDeny(s, o, "mine.example", false)
			saveDeny(s, o, "api.github.com", false)
			saveMount(s, o, config.Mount{Path: "/srv/lib"}, false)
			saveWrite(s, o, ".envrc", false, false)
			saveTool(s, o, "gh", "off")
		})
		g := load()
		if !slices.Equal(g.Ports, []int{3001}) || len(g.Mounts)+len(g.GuardOpen) != 0 || g.Tools["gh"] != "off" || !slices.Equal(g.Deny, []string{"mine.example", "api.github.com"}) {
			t.Errorf("a denial did not hold: %+v", g)
		}
		save(t, p, proj, func(s *config.Saved, o config.Grants) {
			savePorts(s, o, []int{3000}, true)
			saveAllow(s, o, "mine.example")
			saveAllow(s, o, "api.github.com")
			saveMount(s, o, config.Mount{Path: "/srv/lib", RO: true}, true)
			saveWrite(s, o, ".envrc", true, false)
			saveTool(s, o, "gh", "ask")
		})
		if s, _ := config.ReadSaved(p.GlobalDir, proj); s == nil || strings.Join(s.Lines(), "\n") != "egress_allow = ['api.github.com']" {
			t.Errorf("left after allowing it all again: %+v", s)
		}
	})
}

func TestSaveAGuardThatAnotherFileLeavesOpen(t *testing.T) {
	p, proj, _, load := savedBed(t, "", everyKey)
	save(t, p, proj, func(s *config.Saved, o config.Grants) { saveWrite(s, o, ".envrc", false, true) })
	if g := load(); len(g.GuardOpen) != 0 || !slices.Contains(g.GuardFiles, ".envrc") {
		t.Errorf("%+v", g)
	}
	save(t, p, proj, func(s *config.Saved, o config.Grants) { saveWrite(s, o, ".envrc", true, false) })
	if s, err := config.ReadSaved(p.GlobalDir, proj); s != nil || err != nil {
		t.Errorf("left: %+v %v", s, err)
	}
}

func TestSavedFileIsSafeToShareAndToBreak(t *testing.T) {
	p, proj, _, load := savedBed(t, "", "")
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			save(t, p, proj, func(s *config.Saved, o config.Grants) { savePorts(s, o, []int{5000 + 2*i}, true) })
		})
	}
	wg.Wait()
	if n := len(load().Ports); n != 20 {
		t.Errorf("%d of 20 changes at the same time are there", n)
	}
	// what the next start would refuse is not written
	tr := trust.Open(p.StateDir)
	if _, err := config.UpdateSaved(p, proj, tr, func(s *config.Saved) { s.EgressAllow = []string{"*.github.io"} }); err == nil {
		t.Error("saved an entry that no start accepts")
	}
	if len(load().Allow) != 0 {
		t.Error("the refused change was written")
	}
	file, _, _ := config.SavedPath(p.GlobalDir, proj)
	os.WriteFile(file, []byte(config.Line("path", proj)+"\nports = [3000]\negress = 5\n"), 0o644)
	if _, err := config.Load(p, proj, config.Layer{}, tr); err == nil || !strings.Contains(err.Error(), file) {
		t.Errorf("a broken file: %v", err)
	}
	os.Remove(file)
	os.Symlink(p.GlobalDir+"/config", file)
	if _, err := config.Load(p, proj, config.Layer{}, tr); err == nil {
		t.Error("followed a link")
	}
}

// saved-changes 1.4: the printed lines, put into the file, give the state of the session's end.
func TestPrintedLinesGiveTheSameState(t *testing.T) {
	for name, c := range map[string]struct {
		global, policy string
		change         func(o *opened)
		want           []string // parts of the output; nil: nothing is printed
	}{
		"nothing": {"", everyKey, func(*opened) {}, nil},
		"opened and closed again": {"", "", func(o *opened) {
			o.Allow, o.Deny = append(o.Allow, "x.example"), append(o.Deny, "x.example")
		}, nil},
		"new keys": {"", "", func(o *opened) {
			o.Level, o.Allow, o.Ports = "lan", []string{"a.example", "10.0.0.5"}, []int{3000, 3001, 3002, 5432}
			o.Mounts = []config.Mount{{Path: "/srv/docs", RO: true, As: "d"}}
			o.Open, o.Guard = []string{"/workspaces/api/.git/hooks"}, []string{"/workspaces/api/run.sh"}
			o.Tools = map[string]string{"gh": "direct"}
		}, []string{"3000-3002", "gives the agent the credential", "private addresses", "level lan"}},
		"keys that are there": {"", everyKey, func(o *opened) {
			o.Allow, o.Ports = append(o.Allow, "b.example"), []int{3001, 4000}
			o.Mounts, o.Open = append(o.Mounts, config.Mount{Path: "/srv/b"}), append(o.Open, "/workspaces/api/dist")
			o.Tools = map[string]string{"ssh": "ask"}
		}, []string{"mine.example", "'off'"}},
		"guards what the file leaves open": {"", everyKey, func(o *opened) {
			o.Open, o.Guard = nil, []string{"/workspaces/api/.envrc", "/workspaces/api/run.sh"}
		}, []string{"guard_open = []", "run.sh"}},
		"closed": {"", everyKey, func(o *opened) {
			o.Ports, o.Mounts, o.Open, o.Deny = nil, nil, nil, []string{"mine.example"}
		}, []string{"ports = []", "mounts = []", "guard_open = []"}},
	} {
		t.Run(name, func(t *testing.T) {
			p, proj, file, load := savedBed(t, c.global, c.policy)
			g := load()
			start := opened{Level: g.Level, Allow: g.Allow, Deny: g.Deny, Ports: g.Ports, Mounts: g.Mounts, Tools: g.Tools}
			for _, o := range g.GuardOpen {
				start.Open = append(start.Open, "/workspaces/api/"+o)
			}
			end := start
			end.Allow, end.Ports, end.Mounts, end.Open = slices.Clone(g.Allow), slices.Clone(g.Ports), slices.Clone(g.Mounts), slices.Clone(start.Open)
			c.change(&end)
			lines := unsavedLines(p, "api-0a1b", changes{Workdir: proj, Start: start, End: end})
			if (len(lines) == 0) != (c.want == nil) {
				t.Fatalf("printed: %q", lines)
			}
			if c.want == nil {
				return
			}
			text := strings.Join(lines, "\n")
			for _, w := range c.want {
				if !strings.Contains(text, w) {
					t.Errorf("no %q in\n%s", w, text)
				}
			}
			// the user puts the lines at the top, in place of the same keys
			old, _ := os.ReadFile(file)
			body := ""
			for _, l := range lines[1 : len(lines)-2] {
				body += l + "\n"
			}
			for _, l := range strings.Split(string(old), "\n") {
				if k, _, ok := strings.Cut(l, " = "); !ok || !strings.Contains(body, "  "+k+" = ") {
					body += l + "\n"
				}
			}
			os.WriteFile(file, []byte(body), 0o644)
			g = load()
			rel, _ := inProject(proj, end.Open)
			grel, _ := inProject(proj, end.Guard)
			same := func(what string, a, b any) {
				if fmt.Sprint(a) != fmt.Sprint(b) {
					t.Errorf("%s at the next start: %v, want %v\n%s", what, a, b, body)
				}
			}
			slices.Sort(g.Ports)
			same("level", g.Level, end.Level)
			same("allow", g.Allow, end.Allow)
			same("deny", g.Deny, end.Deny)
			same("ports", g.Ports, end.Ports)
			same("mounts", g.Mounts, end.Mounts)
			same("guard_open", g.GuardOpen, rel)
			same("guard_files", g.GuardFiles, grel)
			for _, n := range []string{"gh", "ssh"} {
				same(n, treatment(g.Tools, n), treatment(end.Tools, n))
			}
		})
	}
}

// popup-controls 1.4: a question shows what --save would change, and nothing is written.
func TestWhatAQuestionShowsOfTheSettings(t *testing.T) {
	p, proj, _, _ := savedBed(t, "egress_deny = [\"no.example\"]\n", everyKey)
	diff := func(kind, target string) string {
		return strings.Join(savedDiff(p, proj, savesRequest(kind, target)(proj)), "\n")
	}
	file, _, _ := config.SavedPath(p.GlobalDir, proj)
	for _, c := range [][3]string{
		{"port", "4000", "+ ports = [4000]"}, {"port", "3000", ""}, {"host", "a.example", "+ " + config.Line("egress_allow", []string{"a.example"})},
		{"host", "no.example", ""}, {"write", "/workspaces/api/dist", "+ " + config.Line("guard_open", []string{"dist"})}, {"write", "/workspaces/other/dist", ""},
	} {
		if got := diff(c[0], c[1]); got != c[2] {
			t.Errorf("%s %s: %q, want %q", c[0], c[1], got, c[2])
		}
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("a question wrote the settings")
	}
	save(t, p, proj, func(s *config.Saved, o config.Grants) { savePorts(s, o, []int{4000}, true) })
	if got := diff("port", "5000"); got != "- ports = [4000]\n+ ports = [4000, 5000]" {
		t.Errorf("%q", got)
	}
	m := config.Mount{Path: "/srv/x", RO: true}
	if got := savedDiff(p, proj, func(s *config.Saved, o config.Grants) { saveMount(s, o, m, true) }); len(got) != 1 || got[0] != "+ "+config.Line("mounts", config.MountList([]config.Mount{m})) {
		t.Errorf("%q", got)
	}
	before, _ := os.ReadFile(file)
	os.WriteFile(file, append(before, "nonsense"...), 0o644)
	if got := diff("port", "5000"); got != "" {
		t.Errorf("a file that cannot be read: %q", got)
	}
}
