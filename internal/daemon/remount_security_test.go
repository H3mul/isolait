//go:build security

package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// redeclare-grants: a mount changes its mode in a running session.

const tryMount = `cd /; m=/workspaces/%[1]s; (echo x > $m/new) 2>/dev/null && echo w=ok || echo w=refused; (echo x > $m/.git/config) 2>/dev/null && echo cfg=ok || echo cfg=refused; cat $m/.isolait/config 2>/dev/null && echo hidden=no`

func remount(t *testing.T, e env, spec Spec, src, was, want string, hold ...Hold) MountInfo {
	t.Helper()
	a := MountAsk{Src: src, Mode: want, Was: was}
	if len(hold) > 0 {
		a.Hold = hold[0]
	}
	mi, err := Mount(e.base, spec.ID, a)
	if err != nil || mi.Mode != want || mi.Was != was {
		t.Fatalf("%s to %s: %+v, %v", was, want, mi, err)
	}
	return mi
}

func TestMountChangesItsMode(t *testing.T) {
	e, spec, run := hotSession(t, nil)
	lib := extraDir(t, e, "lib", nil)
	guardRepo(t, lib)
	try := fmt.Sprintf(tryMount, "lib")
	check := func(when, w string) {
		t.Helper()
		if out := run(try); line(out, "w") != w || line(out, "cfg") != "refused" || strings.Contains(out, "hidden=no") {
			t.Fatalf("%s: want writes %s, and the guard on:\n%s", when, w, out)
		}
	}
	if _, err := AddMount(e.base, spec.ID, lib, "", true); err != nil {
		t.Fatal(err)
	}
	check("read-only", "refused")
	if mi, err := LookMount(e.base, spec.ID, MountAsk{Src: lib}); err != nil || !mi.Already || mi.Mode != "ro" {
		t.Errorf("no mode named: %+v, %v", mi, err)
	}
	remount(t, e, spec, lib, "ro", "rw")
	check("writable", "ok")
	if _, err := SetWrite(e.base, spec.ID, false, "/workspaces/lib/a.txt", "", false); err != nil { // the user's own
		t.Fatal(err)
	}
	if _, err := SetWrite(e.base, spec.ID, true, "/workspaces/lib/.git/config", "", false); err != nil {
		t.Fatal(err)
	}
	remount(t, e, spec, lib, "rw", "ro")
	check("read-only again", "refused")
	if c, err := SetWrite(e.base, spec.ID, false, "/workspaces/lib/new", "", false); err != nil || !c.Already {
		t.Errorf("deny write in a read-only mount: %+v, %v", c, err)
	}
	if _, err := SetWrite(e.base, spec.ID, true, "/workspaces/lib/new", "", false); err == nil || !strings.Contains(err.Error(), "mount --rw") {
		t.Errorf("allow write in a read-only mount: %v", err)
	}
	remount(t, e, spec, lib, "ro", "rw")
	check("writable again; what was opened is guarded", "ok")
	if out := run(`(echo x > /workspaces/lib/a.txt) 2>/dev/null && echo a=ok || echo a=refused`); line(out, "a") != "refused" {
		t.Errorf("what the user guarded was opened by the way: %s", out)
	}
	time.Sleep(2500 * time.Millisecond) // the watch looks at the mounts
	check("after the watch", "ok")

	// the caller's view has to be the present one, and the source the one that was shown
	for _, a := range []MountAsk{{Src: lib, Mode: "rw", Was: "ro"}, {Src: lib, Mode: "rw"}, {Src: lib, Mode: "ro", Was: "rw", Same: "1:1"}} {
		if _, err := Mount(e.base, spec.ID, a); err == nil {
			t.Errorf("%+v was done", a)
		}
	}
	check("after the refusals", "ok")
	st, _ := Query(e.base, spec.ID)
	if len(st.Mounts) != 2 || st.Mounts[0].Path != "/workspaces/proj" {
		t.Errorf("%+v", st.Mounts)
	}
	// the session's own directory: its shell is in there
	if _, err := Mount(e.base, spec.ID, MountAsk{Src: spec.Workdir, Mode: "ro", Was: "rw"}); err == nil || strings.Contains(err.Error(), "init (pid") || !strings.Contains(err.Error(), "(pid") {
		t.Errorf("its shell is in there: %v", err)
	}
}

// 1.1: the session's own directory keeps its place as the first, and programs that start afterwards see the change.
func TestStartDirectoryChangesItsMode(t *testing.T) {
	e, spec, run := hotSession(t, func(s *Spec) { guardRepo(t, s.Workdir); s.RO = true })
	try := `(echo x > new) 2>/dev/null && echo w=ok || echo w=refused; (echo x > .git/config) 2>/dev/null && echo cfg=ok || echo cfg=refused`
	if out := run(try); line(out, "w") != "refused" || line(out, "cfg") != "refused" {
		t.Fatal(out)
	}
	remount(t, e, spec, spec.Workdir, "ro", "rw")
	if out := run(try); line(out, "w") != "ok" || line(out, "cfg") != "refused" {
		t.Errorf("started in the directory after the change:\n%s", out)
	}
	if st, _ := Query(e.base, spec.ID); st.Mounts[0].Path != "/workspaces/proj" || st.Mounts[0].Mode != "rw" {
		t.Errorf("%+v", st.Mounts)
	}
}

// 1.1: a program that writes without a pause sees the old mount or the new one, never none and never one without its guard.
func TestNoMomentWithoutTheMountOrItsGuard(t *testing.T) {
	e, spec, run := hotSession(t, nil)
	lib := extraDir(t, e, "lib", nil)
	guardRepo(t, lib)
	if _, err := AddMount(e.base, spec.ID, lib, "", true); err != nil {
		t.Fatal(err)
	}
	out := make(chan string)
	go func() {
		out <- run(`cat > /tmp/w.py <<'P'
import os,time
end=time.time()+4; seen=set(); n=0
def put(p):
    try:
        os.close(os.open(p,os.O_WRONLY|os.O_CREAT)); return 'ok'
    except OSError as x: return str(x.errno)
while time.time()<end:
    n+=1
    seen.add('git '+put('/workspaces/lib/.git/config')); seen.add('new '+put('/workspaces/lib/w')); seen.add('there %s'%os.path.exists('/workspaces/lib/.git'))
print('n=%d'%(n>100)); print('seen='+','.join(sorted(seen)).replace(' ','_'))
P
python3 /tmp/w.py`)
	}()
	time.Sleep(time.Second)
	for end, was := time.Now().Add(2*time.Second), "ro"; time.Now().Before(end); {
		to := map[string]string{"ro": "rw", "rw": "ro"}[was]
		if _, err := Mount(e.base, spec.ID, MountAsk{Src: lib, Mode: to, Was: was}); err != nil {
			if strings.Contains(err.Error(), "in use by") { // the writer had a file open in this moment
				continue
			}
			t.Fatal(err)
		}
		was = to
	}
	if o := <-out; line(o, "n") != "1" || line(o, "seen") != "git_30,new_30,new_ok,there_True" {
		t.Errorf("want only read-only errors (30) at the guard:\n%s", o)
	}
}

// 1.2: read-only is not said while a program can still write.
func TestReadOnlyWaitsForPrograms(t *testing.T) {
	e, spec, run := hotSession(t, nil)
	lib := extraDir(t, e, "lib", map[string]string{"f": "1"})
	if _, err := AddMount(e.base, spec.ID, lib, "", false); err != nil {
		t.Fatal(err)
	}
	for name, use := range map[string]string{"cwd": `cd /workspaces/lib; exec sleep 300`, "open file": `exec sleep 300 3>>/workspaces/lib/f`} {
		run(`(setsid bash -c '` + use + `' >/dev/null 2>&1 &); sleep 0.3`)
		if _, err := Mount(e.base, spec.ID, MountAsk{Src: lib, Mode: "ro", Was: "rw"}); err == nil || !strings.Contains(err.Error(), "sleep (pid") || strings.Contains(err.Error(), "--force") {
			t.Errorf("%s: %v", name, err)
		}
		if out := run(`cd /; (echo x >> /workspaces/lib/f) && echo w=ok; pkill sleep; sleep 0.2`); line(out, "w") != "ok" {
			t.Errorf("%s: changed all the same: %s", name, out)
		}
	}
	// mounted twice, and as a part of another mount
	if _, err := AddMount(e.base, spec.ID, lib, "copy", false); err != nil {
		t.Fatal(err)
	}
	if mi, err := LookMount(e.base, spec.ID, MountAsk{Src: lib, Mode: "ro"}); err != nil || mi.Path != "/workspaces/lib" {
		t.Errorf("the one with the default name: %+v, %v", mi, err)
	}
	two := extraDir(t, e, "two", nil)
	for _, as := range []string{"x", "y"} {
		if _, err := AddMount(e.base, spec.ID, two, as, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := LookMount(e.base, spec.ID, MountAsk{Src: two, Mode: "ro"}); err == nil || !strings.Contains(err.Error(), "--as") {
		t.Errorf("which of the two: %v", err)
	}
	mi, err := Mount(e.base, spec.ID, MountAsk{Src: lib, As: "lib", Mode: "ro", Was: "rw"})
	if err != nil || !strings.Contains(strings.Join(mi.Notes, "\n"), "still writable at /workspaces/copy") {
		t.Errorf("%+v, %v", mi, err)
	}
	// to writable: a program in there does not stop it, and is named
	run(`(setsid bash -c 'cd /workspaces/lib; exec sleep 300' >/dev/null 2>&1 &); sleep 0.3`)
	mi, err = Mount(e.base, spec.ID, MountAsk{Src: lib, As: "lib", Mode: "rw", Was: "ro"})
	if err != nil || !strings.Contains(strings.Join(mi.Notes, "\n"), "sleep (pid") {
		t.Errorf("%+v, %v", mi, err)
	}
}

// 1.2: what the agent wrote into a held folder stays there while the mount is read-only.
func TestHeldFolderSurvivesReadOnly(t *testing.T) {
	e, spec, run := hotSession(t, nil)
	lib := extraDir(t, e, "lib", nil)
	os.MkdirAll(filepath.Join(lib, "dist"), 0o755)
	os.WriteFile(filepath.Join(lib, "dist", "host"), []byte("h"), 0o644)
	hold := Hold{Dir: filepath.Join(filepath.Dir(e.base), "layers"), Folders: []string{"dist"}}
	if _, err := AddMount(e.base, spec.ID, lib, "", false, hold); err != nil {
		t.Fatal(err)
	}
	ls := `cd /; echo ls=$(ls /workspaces/lib/dist | tr '\n' ,)`
	if out := run(`echo a > /workspaces/lib/dist/agent; ` + ls); line(out, "ls") != "agent,host," {
		t.Fatal(out)
	}
	remount(t, e, spec, lib, "rw", "ro")
	if out := run(ls); line(out, "ls") != "host," {
		t.Errorf("read-only shows the folder of the host: %s", out)
	}
	remount(t, e, spec, lib, "ro", "rw", hold)
	if out := run(ls); line(out, "ls") != "agent,host," {
		t.Errorf("the layer is gone: %s", out)
	}
	if _, err := os.Stat(filepath.Join(lib, "dist", "agent")); err == nil {
		t.Error("what was held reached the host")
	}
}

// 1.1: a file that an editor replaced.
func TestMountAgainShowsTheNewFile(t *testing.T) {
	e, spec, run := hotSession(t, nil)
	d := extraDir(t, e, "d", map[string]string{"f": "old"})
	f := filepath.Join(d, "f")
	if _, err := AddMount(e.base, spec.ID, f, "", true); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(f+".new", []byte("new\n"), 0o644)
	os.Rename(f+".new", f)
	mi, err := LookMount(e.base, spec.ID, MountAsk{Src: f})
	if err != nil || mi.Already || mi.Was != "ro" || mi.Mode != "ro" {
		t.Fatalf("%+v, %v", mi, err)
	}
	remount(t, e, spec, f, "ro", "ro")
	if out := run(`cat /workspaces/f`); !strings.Contains(out, "new\n") {
		t.Error(out)
	}
	if mi, err := LookMount(e.base, spec.ID, MountAsk{Src: f}); err != nil || !mi.Already {
		t.Errorf("%+v, %v", mi, err)
	}
}

// 1.1: a change that fails leaves the mount with all it had. The daemon's part runs here without a sandbox check of its own.
func TestFailedChangeIsRolledBack(t *testing.T) {
	e, spec, run := hotSession(t, func(s *Spec) { guardRepo(t, s.Workdir); s.RO, s.RogueMount = true, true })
	if _, err := Mount(e.base, spec.ID, MountAsk{Src: spec.Workdir, Mode: "rw", Was: "ro"}); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("got %v", err)
	}
	if out := run(fmt.Sprintf(tryMount, "proj")); line(out, "w") != "refused" || line(out, "cfg") != "refused" {
		t.Errorf("not as before:\n%s", out)
	}
	if st, _ := Query(e.base, spec.ID); st.Mounts[0].Mode != "ro" {
		t.Errorf("%+v %+v", st.Mounts, st.Guard)
	}
}
