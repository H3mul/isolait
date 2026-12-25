//go:build security

package daemon

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/mounts"
	"github.com/H3mul/isolait/internal/review"
)

// Held folders against the real kernel (workspace-review 2.2, 2.3).

func heldRepo(t *testing.T, dir string) {
	t.Helper()
	for f, c := range map[string]string{".gitignore": "node_modules/\n/dist/\n*.o\n.claude/\ncache*/\n", "node_modules/a.js": "host\n", "node_modules/b.js": "host\n", "node_modules/pkg/c.js": "host\n",
		"pkgs/one/node_modules/d.js": "host\n", "src/x.c": "x\n", "src/x.o": "o\n", ".claude/settings.json": "{}\n", "a.txt": "a\n"} {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, f)), 0o755)
		os.WriteFile(filepath.Join(dir, f), []byte(c), 0o644)
	}
	os.Symlink("/etc", filepath.Join(dir, "cache-link"))
	for _, a := range [][]string{{"init", "-q"}, {"add", "."}, {"-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, a...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", a, err, out)
		}
	}
}

func hold(t *testing.T, e env, dir string) (Hold, []string) {
	t.Helper()
	git, _ := exec.LookPath("git")
	real, _ := filepath.EvalSymlinks(dir)
	s, err := review.Open(e.state, filepath.Base(dir), real, mounts.Guard{Git: git, Home: e.base})
	if err != nil {
		t.Fatal(err)
	}
	f, notes, err := s.Folders()
	if err != nil {
		t.Fatal(err)
	}
	return Hold{Dir: s.HeldDir(), Folders: f}, notes
}

func (e env) shell(t *testing.T, id string) func(string) string {
	return func(script string) string {
		t.Helper()
		c, raw, r := dialAttach(t, e, id, attach.HelloMsg{Mode: attach.ModeExec, Argv: []string{"bash", "-c", script + "; echo done-exec"}, Term: "xterm", Cols: 200, Rows: 50})
		if !r.OK {
			t.Fatalf("exec: %+v", r)
		}
		return strings.ReplaceAll(readUntil(t, c, raw, "done-exec\r\n"), "\r", "")
	}
}

func hostFile(e env, f string) string {
	b, err := os.ReadFile(filepath.Join(e.work, f))
	if err != nil {
		return "absent"
	}
	return strings.TrimSpace(string(b))
}

func TestIgnoredFoldersStayInTheSandbox(t *testing.T) {
	e := newEnv(t)
	heldRepo(t, e.work)
	h, notes := hold(t, e, e.work)
	if got := strings.Join(h.Folders, " "); !strings.Contains(got, "dist") || !strings.Contains(got, "pkgs/one/node_modules") || strings.Contains(got, "src") || strings.Contains(got, "cache-link") {
		t.Errorf("folders: %q %q", got, notes)
	}
	start := func(mut func(*Spec)) (Spec, func(string) string, Status) {
		t.Helper()
		spec := e.spec(t, "sh")
		spec.Hold, _ = hold(t, e, e.work)
		if mut != nil {
			mut(&spec)
		}
		if err := Launch(spec, os.Args[0]); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { Stop(e.base, spec.ID) })
		st, err := Query(e.base, spec.ID)
		if err != nil {
			t.Fatal(err)
		}
		return spec, e.shell(t, spec.ID), st
	}
	one, run, st := start(nil)
	if got := strings.Join(st.Guard.Held, " "); got != "/workspaces/proj/dist /workspaces/proj/node_modules /workspaces/proj/pkgs/one/node_modules" {
		t.Errorf("held: %q", got)
	}
	if w := strings.Join(st.Warnings, "\n"); !strings.Contains(w, ".claude is not held") || !strings.Contains(w, "guarded .claude/settings.json") {
		t.Errorf("a folder with a guarded file is not named: %q", w)
	}
	out := run(`cat node_modules/a.js; echo agent > node_modules/a.js && rm node_modules/b.js && echo new > dist/out && echo z > pkgs/one/node_modules/z
		sed -i '/dist/d' .gitignore; echo more > dist/more
		(mv pkgs pkgs2 || mv pkgs/one pkgs/two || mv node_modules nm2) 2>/dev/null && echo mv=moved || echo mv=refused
		echo a=$(cat node_modules/a.js); ls node_modules/b.js 2>/dev/null; echo ok > a.txt`)
	if line(out, "a") != "agent" || line(out, "mv") != "refused" || !strings.Contains(out, "host") {
		t.Errorf("%s", out)
	}
	for f, want := range map[string]string{"node_modules/a.js": "host", "node_modules/b.js": "host", "dist/out": "absent", "dist/more": "absent", "pkgs/one/node_modules/z": "absent", "a.txt": "ok"} {
		if got := hostFile(e, f); got != want {
			t.Errorf("host's %s: %q, want %q", f, got, want)
		}
	}

	// a second session at the same time: its own temporary layer
	two, run2, st2 := start(nil)
	if !strings.Contains(strings.Join(st2.Warnings, "\n"), "is deleted when it ends") {
		t.Errorf("the second session does not say that its layers are temporary: %q", st2.Warnings)
	}
	if out := run2("echo a=$(cat node_modules/a.js); echo second > node_modules/a.js; echo two > node_modules/two"); line(out, "a") != "host" {
		t.Errorf("%s", out)
	}
	if out := run("echo a=$(cat node_modules/a.js) ; test -e node_modules/two && echo leaked"); line(out, "a") != "agent" || strings.Contains(out, "leaked") {
		t.Errorf("sessions share a layer: %s", out)
	}
	Stop(e.base, two.ID)
	if left, _ := filepath.Glob(filepath.Join(h.Dir, "tmp-*")); len(left) != 0 {
		t.Errorf("temporary layers left: %v", left)
	}

	// the host replaces the folder: it is held again
	os.RemoveAll(filepath.Join(e.work, "node_modules"))
	eventually(t, "the replaced folder to be held", func() bool {
		s, err := Query(e.base, one.ID)
		return err == nil && strings.Contains(strings.Join(s.Guard.Held, " ")+" ", "proj/node_modules ")
	})
	run("echo again > node_modules/again")
	if got := hostFile(e, "node_modules/again"); got != "absent" {
		t.Errorf("a write reached the host after the folder was replaced: %q", got)
	}
	Stop(e.base, one.ID)

	// the next session sees what the first one wrote; dist is no longer ignored and so no longer held
	_, run, st = start(nil)
	if out := run("echo a=$(cat node_modules/a.js)"); line(out, "a") != "agent" {
		t.Errorf("the layer did not last: %s", out)
	}
	if strings.Contains(strings.Join(st.Guard.Held, " "), "dist") {
		t.Errorf("%v", st.Guard.Held)
	}
}

func TestLettingAHeldFolderOut(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("untouched\n"), 0o644)
	e, spec, run := hotSession(t, nil)
	d := filepath.Join(filepath.Dir(e.base), "p")
	heldRepo(t, d)
	os.WriteFile(filepath.Join(d, "node_modules/victim"), []byte("v\n"), 0o644)
	os.Symlink(filepath.Dir(secret), filepath.Join(d, "node_modules/hostlink"))
	h, _ := hold(t, e, d)
	if _, err := AddMount(e.base, spec.ID, d, "", false, h); err != nil {
		t.Fatal(err)
	}
	host := func(f string) string {
		b, err := os.ReadFile(filepath.Join(d, f))
		if err != nil {
			return "absent"
		}
		return strings.TrimSpace(string(b))
	}
	const nm = "/workspaces/p/node_modules"
	ask := func() WriteChange {
		t.Helper()
		c, err := SetWrite(e.base, spec.ID, true, nm, "", false)
		if err != nil || c.Ask == nil || c.Done != nil {
			t.Fatalf("%+v %v", c, err)
		}
		return c
	}

	// git clean inside, then a refused question: nothing happens on the host
	run("cd /workspaces/p && git -c safe.directory='*' clean -fdxq 2>/dev/null; ls -A node_modules | wc -l")
	if c := ask(); c.Ask.Deleted < 4 || c.Ask.Added+c.Ask.Replaced != 0 {
		t.Errorf("%+v", c.Ask)
	}
	if host("node_modules/a.js") != "host" || host("node_modules/pkg/c.js") != "host" {
		t.Error("asking changed the host")
	}

	run(`cd ` + nm + ` && echo agent > a.js && chmod 755 a.js && mkdir -p new/deep pkg && echo n > new/deep/n && echo only > pkg/only
		ln -s ` + secret + ` out; ln -s ` + filepath.Dir(secret) + ` outdir; mkdir hostlink; echo evil > hostlink/secret; mkfifo pipe; mkdir victim; echo in > victim/in; cd /`)
	seen := ask()
	run("echo later > " + nm + "/later")
	if c, err := SetWrite(e.base, spec.ID, true, nm, seen.Ask.ID, false); err != nil || c.Ask == nil || host("node_modules/later") != "absent" {
		t.Errorf("a change after the question was copied without asking again: %+v %v", c, err)
	}
	seen = ask()
	conn, raw, r := dialAttach(t, e, spec.ID, attach.HelloMsg{Mode: attach.ModeExec, Argv: []string{"bash", "-c", "cd " + nm + " && echo in-use && sleep 60"}, Term: "xterm", Cols: 80, Rows: 24})
	if !r.OK {
		t.Fatal(r)
	}
	readUntil(t, conn, raw, "in-use\r\n")
	if _, err := SetWrite(e.base, spec.ID, true, nm, seen.Ask.ID, false); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("a busy folder was let out: %v", err)
	}
	run("pkill sleep; true")
	raw.Close()
	eventually(t, "the folder to be let out", func() bool {
		c, err := SetWrite(e.base, spec.ID, true, nm, seen.Ask.ID, false)
		return err == nil && c.Done != nil
	})
	for f, want := range map[string]string{"a.js": "agent", "b.js": "absent", "pkg/c.js": "absent", "pkg/only": "only", "new/deep/n": "n", "later": "later", "hostlink/secret": "evil", "victim/in": "in"} {
		if got := host("node_modules/" + f); got != want {
			t.Errorf("%s: %q, want %q", f, got, want)
		}
	}
	if b, _ := os.ReadFile(secret); string(b) != "untouched\n" {
		t.Errorf("a write left the folder through a link: %q", b)
	}
	if l, err := os.Readlink(filepath.Join(d, "node_modules/out")); err != nil || l != secret {
		t.Errorf("a link is not copied as a link: %q %v", l, err)
	}
	if fi, err := os.Stat(filepath.Join(d, "node_modules/a.js")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("%v %v", fi, err)
	}
	if _, err := os.Lstat(filepath.Join(d, "node_modules/pipe")); err == nil {
		t.Error("a pipe was copied")
	}
	run("echo direct > " + nm + "/direct")
	if host("node_modules/direct") != "direct" {
		t.Error("a later write does not reach the host")
	}

	// held again
	if c, err := SetWrite(e.base, spec.ID, false, nm, "", false); err != nil || !c.Held {
		t.Fatalf("%+v %v", c, err)
	}
	run("echo back > " + nm + "/back")
	if host("node_modules/back") != "absent" {
		t.Error("not held again")
	}
	if _, err := SetWrite(e.base, spec.ID, true, nm+"/a.js", "", false); err == nil || !strings.Contains(err.Error(), "held as part of") {
		t.Errorf("%v", err)
	}
	if err := RemoveMount(e.base, spec.ID, "p", false); err != nil {
		t.Fatal(err)
	}

	// guard_open lets it out for good, with what was held
	e2 := e
	s2 := e2.spec(t, "sh")
	s2.Workdir, s2.GuardOpen = d, []string{"node_modules"}
	s2.Hold, _ = hold(t, e, d)
	if err := Launch(s2, os.Args[0]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Stop(e.base, s2.ID) })
	st, _ := Query(e.base, s2.ID)
	if host("node_modules/back") != "back" || strings.Contains(strings.Join(st.Guard.Held, " "), "node_modules ") || !strings.Contains(strings.Join(st.Warnings, "\n"), "copied what earlier sessions wrote") {
		t.Errorf("back=%s %+v %q", host("node_modules/back"), st.Guard, st.Warnings)
	}
}
