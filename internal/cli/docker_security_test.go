//go:build security

package cli

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/containers"
)

// lacks skips a test, and fails it where all it needs has to be there (CI).
func lacks(t *testing.T, why any) {
	t.Helper()
	if os.Getenv("ISOLAIT_NEEDS_ENGINE") != "" {
		t.Fatal(why)
	}
	t.Skip(why)
}

// dockerTestbed starts a session that may use docker, with a static busybox in the project.
func dockerTestbed(t *testing.T, config string) (e *e2e, sid string, in func(script string) (string, int)) {
	t.Helper()
	box, err := exec.LookPath("busybox")
	if err != nil {
		lacks(t, "no busybox, which has to be a static one")
	}
	e, sid, _ = toolTestbed(t, "tool_access = { docker = \"no-ask\" }\n"+config)
	b, err := os.ReadFile(box)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(e.proj, "busybox"), b, 0o755)
	os.WriteFile(filepath.Join(e.proj, "in"), []byte("from-host\n"), 0o644)
	os.WriteFile(filepath.Join(e.proj, "Dockerfile"), []byte("FROM scratch\nCOPY busybox /bin/busybox\nRUN [\"/bin/busybox\", \"--install\", \"-s\", \"/bin\"]\n"+
		"RUN mkdir -p /tmp /data && echo 'app:x:1234:1234::/:/bin/sh' >> /etc/passwd && echo 'app:x:1234:' >> /etc/group && chown 1234 /data\nUSER 1234\nCOPY --chown=1234 in /data/in\nRUN test -O /data/in\n"), 0o644)
	os.WriteFile(filepath.Join(e.proj, "Dockerfile.refused"), []byte("FROM bb\nRUN wget -T 5 http://refused.example/\n"), 0o644)
	os.WriteFile(filepath.Join(e.proj, "Dockerfile.long"), []byte("FROM bb\nRUN echo begun; sleep 300\n"), 0o644)
	return e, sid, func(script string) (string, int) {
		t.Helper()
		p := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", script)
		select {
		case <-p.done:
		case <-time.After(3 * time.Minute):
			status, _ := e.plain("status", "--sid", sid)
			t.Fatalf("%s: no end; it showed %s\n%s", script, p.shown, status)
		}
		return termCodes.ReplaceAllString(p.shown.String(), ""), p.exitCode()
	}
}

func hostHas(text string) bool {
	ps, _ := exec.Command("ps", "axww", "-o", "args").Output()
	return strings.Contains(string(ps), text)
}

const engineArgs = "/tmp/isolait-engine/state" // on the command line of each program of the engine

// container-engine: the scenarios that need the real gVisor and dockerd.
func TestDockerHasAnEngineOfItsOwn(t *testing.T) {
	if err := containers.Missing(); err != nil {
		lacks(t, err)
	}
	e, sid, in := dockerTestbed(t, "")
	stores := func() []string { l, _ := filepath.Glob(e.at("state/isolait/engines/e-*[0-9]")); return l }
	ok := func(what, script, want string) string {
		t.Helper()
		out, code := in(script)
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("%s: %d, want %q: %s", what, code, want, out)
		}
		return out
	}
	if out, _ := e.plain("status", "--sid", sid); !strings.Contains(out, "docker: no-ask") || strings.Contains(out, "root on this machine") {
		t.Fatalf("docker is not allowed, or with a wrong warning: %s", out)
	}
	if hostHas(engineArgs) || len(stores()) > 0 {
		t.Error("an engine runs before the first command")
	}
	began := time.Now()
	if out, code := in("docker version"); code != 0 {
		status, _ := e.plain("status", "--sid", sid)
		t.Fatalf("the engine: %d %s\n%s", code, out, status)
	}
	t.Logf("the first command took %v", time.Since(began))
	if len(stores()) != 1 {
		t.Errorf("stores: %v", stores())
	}

	system, _ := exec.Command("runc", "--version").Output()
	out, _ := in("docker version | grep -A 1 runc")
	t.Logf("runc of the engine: %s; of the system: %s", out, system)
	if os.Getenv("ISOLAIT_NEEDS_ENGINE") != "" && (!strings.Contains(out, "1.6.0") || !strings.Contains(string(system), "1.6.1")) {
		t.Errorf("CI has a runc that does not work in this gVisor, and the older one is not used instead")
	}

	ok("build with users", "docker build -q -t bb .", "sha256:")
	if t.Failed() {
		out, _ := in("docker build --progress=plain -t bb .")
		t.Fatal(out)
	}
	ok("pull through netd", "docker run --rm hello-world", "Hello from Docker")
	if out, code := in("docker run --rm bb sh -c 'echo out; echo err >&2; exit 5' 2>/dev/null"); code != 5 || out != "out\n" {
		t.Errorf("exit status and streams: %d %q", code, out)
	}
	out, code := in("docker run --rm -it bb tty")
	t.Logf("a terminal: %d %s", code, out)

	// project directories, with their modes
	ok("mount", `docker run --rm -u 0 -v "$PWD:/src" bb sh -c 'cat /src/in; echo made > /src/made'`, "from-host")
	if b, _ := os.ReadFile(filepath.Join(e.proj, "made")); string(b) != "made\n" {
		t.Errorf("a file from a container: %q", b)
	}
	if out, code := in(`docker run --rm -u 0 -v "$PWD:/src" bb sh -c 'echo x >> /src/.git/config'`); code == 0 {
		t.Errorf("a container wrote a guarded file: %s", out)
	}
	in(`docker run --rm -u 0 -v "$PWD:/src" bb sh -c 'echo x > /src/build/planted'`)
	if _, err := os.Stat(filepath.Join(e.proj, "build/planted")); err == nil {
		t.Error("a container wrote into a held folder on the host")
	}

	// nothing of the host, also with all rights
	in("docker run --rm -u 0 --privileged -v /:/host bb sh -c 'mount; find /host -xdev -maxdepth 6 -name secretfile; ls /host/home /host/tmp /host/root /host/run; ls /dev' > found 2>&1")
	found, _ := os.ReadFile(filepath.Join(e.proj, "found"))
	if len(found) == 0 || strings.Contains(string(found), "secretfile") || strings.Contains(string(found), filepath.Base(filepath.Dir(e.proj))) || regexp.MustCompile(`(?m)^(sd[a-z]|nvme.*|kvm|mem)$`).Match(found) {
		t.Errorf("a privileged container sees: %s", found)
	}
	if out, _ := in("ls /var/run/docker.sock /run/docker.sock 2>&1; docker ps -a"); strings.Count(out, "\n") != 3 {
		t.Errorf("containers or a socket of the host: %s", out)
	}

	// the network: a service of the host, and a host that is not allowed
	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var reached atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			reached.Add(1)
			c.Close()
		}
	}()
	targets := "127.0.0.1 10.0.2.2 172.17.0.1"
	if as, err := net.InterfaceAddrs(); err == nil {
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
				targets += " " + n.IP.String()
			}
		}
	}
	in(fmt.Sprintf("docker run --rm --network host bb sh -c 'for a in %s; do wget -T 2 -O- http://$a:%d/; done'; docker run --rm bb sh -c 'for a in %s; do wget -T 2 -O- http://$a:%d/; done'", targets, l.Addr().(*net.TCPAddr).Port, targets, l.Addr().(*net.TCPAddr).Port))
	if reached.Load() != 0 {
		t.Errorf("a container reached a service of the host %d times", reached.Load())
	}
	if out, code := in("docker build --no-cache -f Dockerfile.refused ."); code == 0 || !strings.Contains(out, "refused.example. ") {
		t.Errorf("a host that is not allowed: %d %s", code, out)
	}

	// a container in the background outlives an interrupted build, whose steps end
	ok("background", "docker run -d --name bg bb sleep 1000 && docker exec bg echo inside", "inside")
	p := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", "docker build --no-cache --progress=plain -f Dockerfile.long .")
	p.waitFor("begun")
	p.type_("\x03")
	began = time.Now()
	if code := p.exitCode(); code == 0 {
		t.Error("an interrupted build ended well")
	}
	t.Logf("the build ended %v after Ctrl-C", time.Since(began))
	time.Sleep(3 * time.Second)
	out = ok("after Ctrl-C", "docker top bg; docker run --rm --pid host bb ps", "sleep 1000")
	if strings.Count(out, "sleep 1000") < 2 { // from top, and from ps
		t.Errorf("ps does not show the processes of the engine: %s", out)
	}
	if strings.Contains(out, "sleep 300") {
		t.Errorf("the interrupted build goes on: %s", out)
	}

	// so does a build whose caller is killed
	in("docker build --no-cache --progress=plain -f Dockerfile.long . > log 2>&1 & p=$!; until grep -q 'begun$' log; do sleep 0.1; done; kill -KILL $p; sleep 8")
	if out := ok("after a lost connection", "docker top bg; docker run --rm --pid host bb ps", "sleep 1000"); strings.Contains(out, "sleep 300") {
		t.Errorf("a build whose caller is gone goes on: %s", out)
	}

	// another session at the same time has nothing of this one, and its end takes its store and no other
	out, err = e.plain("start", "-d", "--no-review", "sh")
	if err != nil {
		t.Fatal(err, out)
	}
	other := sidRe.FindString(out)
	p = e.onPTY("--sid", other, "exec", "--", "sh", "-c", "docker images -q; docker ps -a -q; docker builder prune -af")
	code = p.exitCode()
	<-p.done
	if out := termCodes.ReplaceAllString(p.shown.String(), ""); code != 0 || !strings.Contains(out, "0B") || regexp.MustCompile(`(?m)^[0-9a-f]{12}`).MatchString(out) {
		t.Errorf("another session sees: %d %s", code, out)
	}
	if len(stores()) != 2 {
		t.Errorf("stores of two sessions: %v", stores())
	}
	if out, err := e.plain("stop", other); err != nil {
		t.Error(out)
	}
	for i := 0; len(stores()) != 1; i++ {
		if i == 60 {
			t.Fatalf("stores after the end of a session: %v", stores())
		}
		time.Sleep(250 * time.Millisecond)
	}
	ok("after the end of another session", "docker exec bg echo inside; docker images -q bb", "inside")

	// an engine that dies: the next command has another, and is told
	exec.Command("pkill", "-KILL", "-f", "runsc.*"+engineArgs).Run()
	time.Sleep(time.Second)
	if out := ok("after the engine died", "docker ps -a -q; docker images -q", "new container engine"); strings.Count(out, "\n") != 1 {
		t.Errorf("something of the old engine is there: %s", out)
	}

	// a folder that is added: also another engine, which has the folder
	lib := e.at("lib")
	os.Mkdir(lib, 0o755)
	os.WriteFile(filepath.Join(lib, "in"), []byte("from-lib\n"), 0o644)
	in("docker build -q -t bb .")
	if out, err := e.plain("mount", "--ro", lib, "--sid", sid); err != nil {
		t.Fatal(out)
	}
	if out := ok("after a mount", "docker images -q", "new container engine"); strings.Count(out, "\n") != 1 {
		t.Errorf("something of the engine before the mount is there: %s", out)
	}
	ok("the folder that was added", "docker build -q -t bb . && docker run --rm -v /workspaces/lib:/l bb cat /l/in", "from-lib")

	// off: nothing stays
	in("docker build -q -t bb . && docker run -d bb sleep 1000")
	if out, err := e.plain("deny", "tool", "docker", "--sid", sid); err != nil {
		t.Error(out)
	}
	for i := 0; hostHas(engineArgs) || len(stores()) > 0; i++ {
		if i == 60 {
			t.Fatalf("left after deny: a process %v, stores %v", hostHas(engineArgs), stores())
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// container-engine: "Bounded storage".
func TestDockerStoreIsBounded(t *testing.T) {
	if err := containers.Missing(); err != nil {
		lacks(t, err)
	}
	e, sid, in := dockerTestbed(t, "docker_storage = \"1G\"\n")
	if out, code := in("docker build -q -t bb ."); code != 0 {
		status, _ := e.plain("status", "--sid", sid)
		t.Fatalf("%d %s\n%s", code, out, status)
	}
	if out, code := in("docker run --rm -u 0 bb dd if=/dev/zero of=/big bs=1M count=1500"); code == 0 || !strings.Contains(out, "o space left") {
		t.Errorf("1.5 GB in a store of 1 GB: %d %s", code, out)
	}
	if out, code := in("docker run --rm bb echo still-here"); code != 0 || !strings.Contains(out, "still-here") {
		t.Errorf("after a full store: %d %s", code, out)
	}
}

// container-engine: "Turning the isolation off".
func TestDockerOfTheHost(t *testing.T) {
	if err := exec.Command("docker", "version").Run(); err != nil {
		lacks(t, "no Docker runs on this machine")
	}
	e, sid, in := dockerTestbed(t, "docker_sandbox = \"off\"\n")
	if out, _ := e.plain("status", "--sid", sid); !strings.Contains(out, "root on this machine") {
		t.Errorf("status does not warn: %s", out)
	}
	tag := "isolait-test-" + sid
	t.Cleanup(func() { exec.Command("docker", "image", "rm", "-f", tag).Run() })
	if out, code := in("docker build -q -t " + tag + " ."); code != 0 {
		t.Fatalf("build: %d %s", code, out)
	}
	if err := exec.Command("docker", "image", "inspect", tag).Run(); err != nil {
		t.Error("the image is not in the engine of the host")
	}
	for _, v := range []string{`-v "$PWD:/src"`, `-v .:/src`, `--volume="$PWD":/src`, `--mount type=bind,source="$PWD",target=/src`} {
		if out, code := in("docker run --rm " + v + " " + tag + " cat /src/in"); code != 0 || out != "from-host\n" {
			t.Errorf("%s: %d %q", v, code, out)
		}
	}
	if hostHas(engineArgs) {
		t.Error("an engine of its own runs as well")
	}
	// the agent itself still has no way to the engine
	if out, _ := in("ls /isolait/docker.sock /var/run/docker.sock /run/docker.sock 2>/dev/null; env | grep DOCKER"); out != "" {
		t.Errorf("the agent's sandbox has the socket: %s", out)
	}
}
