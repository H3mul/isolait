package containers

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain lets the test binary be Exec, which takes over the signals of its process.
func TestMain(m *testing.M) {
	if d := os.Getenv("TEST_ENGINE_DIR"); d != "" {
		dir = d
		code, err := Exec("/workspaces/x", os.Args[1:])
		if err != nil {
			println(err.Error())
			code = 99
		}
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// fakeRunsc puts a runsc in the PATH that runs what it is told on this machine, and like the real one leaves the command
// running when a signal ends it.
func fakeRunsc(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(d, name), []byte("#!/bin/bash\n"+text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("passt", "exit 0\n")
	write("docker", `case $1 in
code) exit 7;;
version) [ -e "$FAKE/up" ];;
sleep) trap 'echo got-int; exit 130' INT; trap 'echo got-term; [ "$2" ] || exit 143' TERM; echo ready; for _ in {1..200}; do sleep 0.05; done;;
*) echo "$@"; cat;;
esac
`)
	write("runsc", `while [ "$1" ]; do case $1 in
--*) [ "$1" = --root ] || [ "$1" = --passt-binary ] && shift; shift;;
exec) shift; break;;
kill) shift; [ "$1" = -pgid ] || exit 9; echo "$2 $4" >> "$FAKE/kills"; kill -"$4" -- -"$2"; exit;;
*) exit 8;;
esac; done
while [ "$1" ]; do case $1 in
-internal-pid-file) pid=$2; shift 2;;
-*) shift 2;;
engine) shift; break;;
esac; done
env --default-signal=INT setsid "$@" <&0 &
[ -z "$pid" ] || { echo $! > "$pid.x"; mv "$pid.x" "$pid"; }
wait $!
`)
	t.Setenv("PATH", d+":"+os.Getenv("PATH"))
	t.Setenv("FAKE", d)
	return d
}

func execCmd(d string, args ...string) (*exec.Cmd, *bytes.Buffer) {
	c := exec.Command(os.Args[0], args...)
	c.Env = append(os.Environ(), "TEST_ENGINE_DIR="+d)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	return c, &out
}

// docker-tool 2.2: exit status, streams, Ctrl-C and a lost connection, against a false runsc.
func TestExec(t *testing.T) {
	d := fakeRunsc(t)
	c, out := execCmd(d, "a", "b c")
	c.Stdin = strings.NewReader("in")
	if err := c.Run(); err != nil || out.String() != "a b c\nin" {
		t.Errorf("%v %q", err, out)
	}
	c, _ = execCmd(d, "code")
	c.Run()
	if c.ProcessState.ExitCode() != 7 {
		t.Errorf("exit status %v", c.ProcessState)
	}
	for _, x := range []struct {
		sig   syscall.Signal
		args  []string
		kills string
		code  int
	}{{syscall.SIGINT, []string{"sleep"}, "2", 130}, {syscall.SIGHUP, []string{"sleep"}, "15", 129}, {syscall.SIGHUP, []string{"sleep", "stubborn"}, "15 9", 129}} {
		os.Remove(d + "/kills")
		c, out := execCmd(d, x.args...)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(500 * time.Millisecond)
		began := time.Now()
		c.Process.Signal(x.sig)
		c.Wait()
		b, _ := os.ReadFile(d + "/kills")
		var got []string
		pid := ""
		for _, l := range strings.Fields(string(b)) {
			if pid == "" {
				pid = l
			} else {
				got, pid = append(got, l), ""
			}
		}
		if strings.Join(got, " ") != x.kills || c.ProcessState.ExitCode() != x.code || time.Since(began) > 3*KillAfter {
			t.Errorf("%v %v: sent %q, status %d after %v, %s", x.sig, x.args, got, c.ProcessState.ExitCode(), time.Since(began), out)
		}
	}
}

func TestReady(t *testing.T) {
	d := fakeRunsc(t)
	dir = d
	time.AfterFunc(500*time.Millisecond, func() { os.WriteFile(d+"/up", nil, 0o600) })
	began := time.Now()
	if err := Ready(); err != nil || time.Since(began) < 400*time.Millisecond {
		t.Errorf("%v after %v", err, time.Since(began))
	}
}

// docker-tool 2.2: what the sandbox of the engine is made like.
func TestSpec(t *testing.T) {
	b, err := json.Marshal(spec(1000, 1001, 5<<10, []mount{{"/workspaces/p", "bind", "/workspaces/p", []string{"rbind", "ro", "nosuid"}}}, "/isolait/init", "_engine", "main"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"dev.gvisor.spec.mount.docker.options":"rw,size=5120m"`, `"dev.gvisor.spec.mount.docker.source":"` + StoreAt + `"`, `"uidMappings":[{"containerID":0,"hostID":1000,"size":1}]`,
		`"destination":"/workspaces/p","type":"bind","source":"/workspaces/p","options":["rbind","ro","nosuid"]`} {
		if !strings.Contains(s, want) {
			t.Errorf("no %s in %s", want, s)
		}
	}
	if strings.Contains(s, `"network"`) {
		t.Error("a network namespace in the config: runsc would not use passt")
	}
}

// docker-tool 2.3: what is missing is named, and nothing is started for it.
func TestMissing(t *testing.T) {
	fresh := func() (string, string) {
		root := t.TempDir()
		usr := filepath.Join(root, "usr")
		os.MkdirAll(usr+"/bin/gvisor-bin", 0o755)
		for _, n := range needs {
			os.WriteFile(filepath.Join(usr, "bin", n), []byte("#!/bin/sh\necho passt 2026_01_20.abcdef0\n"), 0o755)
		}
		return root, usr
	}
	check := func(usr string) error { return missing([]string{usr + "/sbin", usr + "/bin"}, usr+"/") }
	_, usr := fresh()
	if err := check(usr); err != nil {
		t.Fatal(err)
	}
	for _, n := range append([]string{"gvisor-bin"}, needs...) {
		_, usr := fresh()
		os.Remove(filepath.Join(usr, "bin", n))
		if err := check(usr); err == nil || !strings.Contains(err.Error(), n) || !strings.Contains(err.Error(), "docs/secret-tools.md") {
			t.Errorf("without %s: %v", n, err)
		}
	}
	root, usr := fresh()
	os.Rename(usr+"/bin/docker", root+"/docker")
	os.Symlink(root+"/docker", usr+"/bin/docker")
	if err := check(usr); err == nil || !strings.Contains(err.Error(), "docker") {
		t.Errorf("a program outside of /usr: %v", err)
	}
	_, usr = fresh()
	os.WriteFile(usr+"/bin/passt", []byte("#!/bin/sh\necho 'passt 0.0~git20240220.1e6f92b-1'\n"), 0o755)
	if err := check(usr); err == nil || !strings.Contains(err.Error(), "2024_07_26") {
		t.Errorf("an old passt: %v", err)
	}
	for v, old := range map[string]bool{"passt 2024_07_26.57a21d2": false, "passt 2024_06_24.1ee2eca": true, "passt 0.0~git20250503.587980c-2": false, "passt 2024.07.25": true, "": false, "passt unknown": false} {
		if tooOld(v) != old {
			t.Errorf("%q: too old %v", v, !old)
		}
	}
}

// docker-tool 2.4: a store goes with its engine or with the next one; that of a living engine stays.
func TestStore(t *testing.T) {
	base := filepath.Join(t.TempDir(), "engines")
	a, err := NewStore(base, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(base, "e-left")
	os.MkdirAll(left+"/x", 0o755)
	os.WriteFile(left+".lock", nil, 0o600)
	bare := filepath.Join(base, "e-bare") // killed before it had its lock
	os.Mkdir(bare, 0o755)
	b, err := NewStore(base, 1<<62)
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]bool{a.Dir: true, b.Dir: true, left: false, left + ".lock": false, bare: false} {
		if _, err := os.Stat(p); (err == nil) != want {
			t.Errorf("%s: there %v", p, err == nil)
		}
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(base, &fs); err != nil {
		t.Fatal(err)
	}
	half := fs.Bavail * uint64(fs.Bsize) / 2 >> 20
	if a.LimitMB > 1<<10 || b.LimitMB > half+half/10+100 || b.LimitMB == 0 {
		t.Errorf("limits %d and %d MB; half of the free disk is %d", a.LimitMB, b.LimitMB, half)
	}
	a.Remove()
	b.Remove()
	if l, _ := os.ReadDir(base); len(l) != 0 {
		t.Errorf("left: %v", l)
	}
}

// docker-tool 2.5: which runc is used.
func TestPickRunc(t *testing.T) {
	for _, c := range []struct {
		version string
		looks   bool
	}{{"1.6.1", true}, {"1.6.0", false}, {"1.5.4", true}, {"1.5.3", false}, {"1.4.5", true}, {"1.4.4", false}, {"1.3.9", false}, {"1.7.0-rc.1", true}, {"2.0.0", true}, {"0.9.1", false}} {
		if looksUp("runc version "+c.version+"\ncommit: v9.9.9\n") != c.looks {
			t.Errorf("%s: %v", c.version, !c.looks)
		}
	}
	if !looksUp("something else") {
		t.Error("an unknown runc counts as an old one")
	}
	now, old := "runc version 1.6.1", "runc version 1.6.0"
	for _, c := range []struct {
		fixed, have   bool
		version, want string
	}{{true, true, now, "/sys/runc"}, {true, false, now, "/sys/runc"}, {false, true, now, oldRunc}, {false, false, old, "/sys/runc"}, {false, true, old, "/sys/runc"}, {false, false, now, ""}} {
		got, err := pickRunc(c.fixed, "/sys/runc", c.version, c.have)
		if got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("%+v: %q %v", c, got, err)
		}
		if err != nil && (!strings.Contains(err.Error(), oldRunc) || !strings.Contains(err.Error(), "sha256sum -c") || strings.Contains(err.Error(), "\n")) {
			t.Errorf("the message does not help: %v", err)
		}
	}
}

// docker-tool 2.5: gVisor's answer is that of the folder below the mount; without one, "below" is what `..` leads to.
func TestLookupBelow(t *testing.T) {
	d := t.TempDir()
	f, err := os.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if ok, err := entersMountOn(f, d); err != nil || !ok {
		t.Errorf("the same folder: %v %v", ok, err)
	}
	if ok, err := entersMountOn(f, "/proc"); err != nil || ok { // as if /proc were mounted over it and not seen
		t.Errorf("the folder below: %v %v", ok, err)
	}
}

// docker-tool 2.6: the engine of the host gets the paths of the host.
func TestHostArgs(t *testing.T) {
	src := map[string]string{"/workspaces/app": "/home/me/app", "/workspaces/app2": "/srv/two"}
	for in, want := range map[string]string{
		"run -v /workspaces/app:/src x":                                 "run -v /home/me/app:/src x",
		"run -v /workspaces/app/sub:/workspaces/app:ro x":               "run -v /home/me/app/sub:/workspaces/app:ro x",
		"run --volume=/workspaces/app2:/src x":                          "run --volume=/srv/two:/src x",
		"run --volume /workspaces/app2/d:/src x":                        "run --volume /srv/two/d:/src x",
		"run -v/workspaces/app:/src x":                                  "run -v/home/me/app:/src x",
		"run -v .:/src x":                                               "run -v /home/me/app/sub:/src x",
		"run -v ../y:/src x":                                            "run -v /home/me/app/y:/src x",
		"run -v data:/workspaces/app x":                                 "run -v data:/workspaces/app x",
		"run -v /workspaces/app x":                                      "run -v /workspaces/app x",
		"run -v /workspaces/apple:/x x":                                 "run -v /workspaces/apple:/x x",
		"run --mount type=bind,source=/workspaces/app,target=/w x":      "run --mount type=bind,source=/home/me/app,target=/w x",
		"run --mount=type=bind,src=/workspaces/app/a,dst=/workspaces x": "run --mount=type=bind,src=/home/me/app/a,dst=/workspaces x",
		"run --mount type=volume,source=data,target=/workspaces/app x":  "run --mount type=volume,source=data,target=/workspaces/app x",
		"build -t x /workspaces/app":                                    "build -t x /workspaces/app",
		"-v":                                                            "-v",
	} {
		args := strings.Fields(in)
		if got := HostArgs(args, "/workspaces/app/sub", src); !reflect.DeepEqual(got, strings.Fields(want)) {
			t.Errorf("%s: %q", in, got)
		}
		if strings.Join(args, " ") != in {
			t.Errorf("the arguments for the log were changed: %q", args)
		}
	}
}

func TestHostSocket(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(d+"/file", nil, 0o600)
	for _, h := range []string{"tcp://127.0.0.1:2375", "ssh://x", "unix://" + d + "/none", "unix://" + d + "/file"} {
		t.Setenv("DOCKER_HOST", h)
		if s, err := HostSocket(); err == nil {
			t.Errorf("%s: %s", h, s)
		}
	}
}

// docker-tool 2.2: the engine sees /usr read-only, and nothing of the host as set-user-ID.
func TestBinds(t *testing.T) {
	bs, err := binds(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bs {
		if !strings.Contains(strings.Join(b.Options, " "), "nosuid") {
			t.Errorf("%+v", b)
		}
	}
	if len(bs) == 0 || bs[0].Source != "/usr" {
		t.Errorf("%+v", bs)
	}
}
