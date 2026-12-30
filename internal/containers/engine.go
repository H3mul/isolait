// Package containers runs the container engine of the tool `docker`: dockerd in gVisor, in the tool's sandbox. Three programs
// of it are hidden subcommands of isolait: Run and Exec in the tool's sandbox, Main in gVisor. The flags are those of the
// spike of the change docker-tool.
package containers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/H3mul/isolait/internal/sandbox"
	"golang.org/x/sys/unix"
)

const (
	StoreAt = "/isolait/engine-store" // where the tool's sandbox has the folder for images; gVisor keeps one file in it
	id      = "engine"

	ReadyWait = 60 * time.Second // for dockerd to answer
	KillAfter = 2 * time.Second  // a command whose caller is gone gets this long to end
)

// dir is where the tool's sandbox has the bundle and the state of gVisor. A variable for the tests.
var dir = "/tmp/isolait-engine"

// caps is what dockerd gets inside gVisor: root there, and nothing on the host.
var caps = []string{"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "NET_ADMIN", "NET_RAW", "SETFCAP", "SETGID",
	"SETPCAP", "SETUID", "SYS_ADMIN", "SYS_CHROOT", "SYS_PTRACE"}

// runsc is the start of each command line of gVisor.
func runsc() ([]string, error) {
	bin, err := exec.LookPath("runsc")
	if err != nil {
		return nil, err
	}
	passt, err := exec.LookPath("passt")
	if err != nil {
		return nil, err
	}
	return []string{bin, "--root", filepath.Join(dir, "state"), "--ignore-cgroups", "--network=sandbox", "--passt-binary", passt,
		"--overlay2=root:memory", "--allow-suid", "--net-raw", "--allow-packet-socket-write"}, nil
}

type mount struct {
	Destination string   `json:"destination"`
	Type        string   `json:"type"`
	Source      string   `json:"source"`
	Options     []string `json:"options,omitempty"`
}

// spec is the OCI config of the gVisor sandbox. It maps one user ID, as an unprivileged process can map no more, and has no
// network namespace: runsc would take that for a network that somebody else made.
func spec(uid, gid int, limitMB uint64, binds []mount, argv ...string) map[string]any {
	std := []string{"nosuid", "noexec", "nodev"}
	mounts := []mount{
		{"/proc", "proc", "proc", nil},
		{"/dev", "tmpfs", "tmpfs", []string{"nosuid", "mode=755"}},
		{"/dev/pts", "devpts", "devpts", []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"}},
		{"/dev/shm", "tmpfs", "shm", append([]string{"mode=1777"}, std...)},
		{"/sys", "sysfs", "sysfs", std},
		{"/sys/fs/cgroup", "cgroup", "cgroup", append([]string{"rw"}, std...)},
		{"/run", "tmpfs", "run", []string{"mode=755"}},
		{"/tmp", "tmpfs", "tmp", []string{"mode=1777"}},
		{"/var/lib/docker", "bind", StoreAt, []string{"rw", "rbind"}}, // with the notes below: a tmpfs, kept in a file there
	}
	note := "dev.gvisor.spec.mount.docker."
	var all []string
	for _, c := range caps {
		all = append(all, "CAP_"+c)
	}
	var spaces []map[string]string
	for _, n := range []string{"pid", "ipc", "uts", "mount", "user"} {
		spaces = append(spaces, map[string]string{"type": n})
	}
	one := func(host int) []map[string]int {
		return []map[string]int{{"containerID": 0, "hostID": host, "size": 1}}
	}
	return map[string]any{
		"ociVersion": "1.0.2",
		"process": map[string]any{
			"user": map[string]int{"uid": 0, "gid": 0}, "args": argv, "cwd": "/", "env": []string{"PATH=" + shimDir + ":" + path, "HOME=/root"},
			"capabilities": map[string]any{"bounding": all, "effective": all, "permitted": all},
		},
		"root": map[string]any{"path": "rootfs"}, "hostname": id, "mounts": append(mounts, binds...),
		"annotations": map[string]string{note + "source": StoreAt, note + "type": "tmpfs", note + "share": "container", note + "options": fmt.Sprintf("rw,size=%dm", limitMB)},
		"linux":       map[string]any{"namespaces": spaces, "uidMappings": one(uid), "gidMappings": one(gid)},
	}
}

const path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// binds are the folders of the tool's sandbox that the engine sees: the programs, the certificates and the projects. The
// owners of the host are not mapped, so no set-user-ID program of the host may count.
func binds(root string) (out []mount, err error) {
	add := func(p string) error {
		var st unix.Statfs_t
		if err := unix.Statfs(p, &st); err != nil {
			return err
		}
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		at := filepath.Join(root, p)
		if fi.IsDir() {
			err = os.MkdirAll(at, 0o755)
		} else if err = os.MkdirAll(filepath.Dir(at), 0o755); err == nil {
			err = os.WriteFile(at, nil, 0o644)
		}
		mode := "rw"
		if st.Flags&unix.ST_RDONLY != 0 {
			mode = "ro"
		}
		out = append(out, mount{p, "bind", p, []string{"rbind", mode, "nosuid"}})
		return err
	}
	for _, p := range []string{"/usr", "/etc/ssl", "/etc/ca-certificates", "/etc/pki", "/etc/alternatives"} {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if err := add(p); err != nil {
			return nil, err
		}
	}
	projects, err := os.ReadDir(sandbox.Workspaces)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, e := range projects {
		if err := add(filepath.Join(sandbox.Workspaces, e.Name())); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// bundle writes the root and the config of the gVisor sandbox.
func bundle(limitMB uint64) (string, error) {
	b := filepath.Join(dir, "bundle")
	root := filepath.Join(b, "rootfs")
	for _, d := range []string{"proc", "dev", "sys", "run", "tmp", "root", "var/lib/docker", "etc", "isolait", "workspaces"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			return "", err
		}
	}
	for _, d := range []string{"bin", "sbin", "lib", "lib64"} {
		if to, err := os.Readlink("/" + d); err == nil {
			if err := os.Symlink(to, filepath.Join(root, d)); err != nil {
				return "", err
			}
		}
	}
	if err := os.Symlink("/run", filepath.Join(root, "var/run")); err != nil {
		return "", err
	}
	files := map[string]string{"passwd": "root:x:0:0:root:/root:/bin/sh\n", "group": "root:x:0:\ndocker:x:999:\n", "hosts": "127.0.0.1 localhost " + id + "\n"}
	for _, f := range []string{"resolv.conf", "ld.so.cache"} {
		if data, err := os.ReadFile("/etc/" + f); err == nil {
			files[f] = string(data)
		}
	}
	for f, text := range files {
		if err := os.WriteFile(filepath.Join(root, "etc", f), []byte(text), 0o644); err != nil {
			return "", err
		}
	}
	// ponytail: a copy of isolait in memory, some 15 MB; a mount of the one file would do and was not tried in the spike
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(root, sandbox.InitPath), self, 0o755); err != nil {
		return "", err
	}
	bs, err := binds(root)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(spec(os.Getuid(), os.Getgid(), limitMB, bs, sandbox.InitPath, "_engine", "main"))
	if err != nil {
		return "", err
	}
	return b, os.WriteFile(filepath.Join(b, "config.json"), data, 0o600)
}

// Run becomes the gVisor sandbox with dockerd in it. It returns only an error.
func Run(limitMB uint64) error {
	rs, err := runsc()
	if err != nil {
		return err
	}
	b, err := bundle(limitMB)
	if err != nil {
		return err
	}
	return syscall.Exec(rs[0], append(rs, "run", "-bundle", b, id), os.Environ())
}

// Ready waits until dockerd answers. The caller ends it when the engine is gone.
func Ready() error {
	var out []byte
	for end := time.Now().Add(ReadyWait); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		cmd, err := command("/", "", nil, "version")
		if err != nil {
			return err
		}
		if out, err = cmd.CombinedOutput(); err == nil {
			return nil
		}
	}
	return fmt.Errorf("it did not answer within %s: %s", ReadyWait, bytes.TrimSpace(out))
}

// command is `docker` with args in the engine. With a pidFile, gVisor writes the number there that the process has inside.
func command(cwd, pidFile string, env []string, args ...string) (*exec.Cmd, error) {
	rs, err := runsc()
	if err != nil {
		return nil, err
	}
	rs = append(rs, "exec", "-cwd", cwd, "-env", "PATH="+path, "-env", "HOME=/root")
	for _, kv := range env {
		rs = append(rs, "-env", kv)
	}
	if pidFile != "" {
		rs = append(rs, "-internal-pid-file", pidFile)
	}
	rs = append(rs, id, "docker")
	return exec.Command(rs[0], append(rs[1:], args...)...), nil
}

// Exec runs `docker` with the arguments of the agent and returns its exit status. Without a terminal, `runsc exec` ends with
// a signal and leaves the command running, so signals go into gVisor from here, and `runsc` does not get them.
func Exec(cwd string, args []string) (int, error) {
	if !strings.HasPrefix(cwd, sandbox.Workspaces+"/") {
		cwd = "/root"
	}
	tmp, err := os.MkdirTemp("", "docker-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(tmp)
	pidFile := filepath.Join(tmp, "pid")
	var env []string
	if t := os.Getenv("TERM"); t != "" {
		env = []string{"TERM=" + t}
	}
	cmd, err := command(cwd, pidFile, env, args...)
	if err != nil {
		return 0, err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	sig := make(chan os.Signal, 8)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	for {
		select {
		case err := <-done:
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				if ws := ee.Sys().(syscall.WaitStatus); ws.Signaled() {
					return 128 + int(ws.Signal()), nil
				}
				return ee.ExitCode(), nil
			}
			return 0, err
		case s := <-sig:
			if s != syscall.SIGHUP {
				send(pidFile, s.(syscall.Signal))
				continue
			}
			// whoever ran it is gone
			send(pidFile, syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(KillAfter):
				send(pidFile, syscall.SIGKILL)
			}
			cmd.Process.Kill()
			return 128 + int(syscall.SIGHUP), nil
		}
	}
}

// send gives a signal to the process in gVisor whose number is in pidFile, once it is there, and to its whole group, as a
// terminal does: with one, docker counts on that, and does not tell its helper that builds.
func send(pidFile string, s syscall.Signal) {
	var pid string
	for range 20 {
		if data, err := os.ReadFile(pidFile); err == nil && len(data) > 0 {
			pid = strings.TrimSpace(string(data))
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	rs, err := runsc()
	if err != nil || pid == "" {
		return
	}
	exec.Command(rs[0], append(rs[1:], "kill", "-pgid", pid, id, fmt.Sprint(int(s)))...).Run()
}
