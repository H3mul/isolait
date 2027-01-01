package containers

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// needs are the programs of the host that the engine is made of.
var needs = []string{"runsc", "docker", "dockerd", "containerd", "containerd-shim-runc-v2", "runc", "iptables-legacy", "passt"}

const oldestPasst = "20240726" // runsc refuses an older one

// Missing says why the engine cannot run on this machine, or nil. It starts nothing but `passt --version`.
func Missing() error { return missing(strings.Split(path, ":"), "/usr/") }

func missing(dirs []string, below string) error {
	var gone, outside []string
	at := map[string]string{}
next:
	for _, n := range needs {
		for _, d := range dirs {
			p := filepath.Join(d, n)
			if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
				continue
			}
			real, err := filepath.EvalSymlinks(p)
			if err != nil || !strings.HasPrefix(real, below) {
				outside = append(outside, n)
				continue next
			}
			if n == "runsc" { // gVisor is several programs, and runsc looks for the others here
				if _, err := os.Stat(filepath.Join(filepath.Dir(real), "gvisor-bin")); err != nil {
					gone = append(gone, "gvisor-bin (beside runsc)")
				}
			}
			at[n] = p
			continue next
		}
		gone = append(gone, n)
	}
	var why []string
	if len(gone) > 0 {
		why = append(why, "these programs are not installed below "+below+": "+strings.Join(gone, ", "))
	}
	if len(outside) > 0 {
		why = append(why, "these programs are links to a place that the sandbox does not have: "+strings.Join(outside, ", "))
	}
	if p := at["passt"]; p != "" {
		// not an error when it says nothing: some builds lose the text without a terminal, and runsc looks again
		if out, _ := exec.Command(p, "--version").Output(); tooOld(string(out)) {
			why = append(why, "passt is older than 2024_07_26")
		}
	}
	if why != nil {
		return errors.New("docker needs an engine of its own, and " + strings.Join(why, "; ") + `. See docs/secret-tools.md, "Containers"`)
	}
	return nil
}

var passtDate = regexp.MustCompile(`(?m)^passt .*?(20\d\d)[._]?(\d\d)[._]?(\d\d)`)

func tooOld(version string) bool {
	m := passtDate.FindStringSubmatch(version)
	return m != nil && m[1]+m[2]+m[3] < oldestPasst
}

// Store is a folder on the disk for what one engine stores.
type Store struct {
	Dir     string
	LimitMB uint64
	lock    *os.File
}

// NewStore makes a store in base, and removes those whose isolait is gone. The limit is that of the user or half of the free
// disk, whichever is less: a disk that is full before the limit could end the engine with a crash.
func NewStore(base string, limit uint64) (*Store, error) {
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, err
	}
	all, err := os.Open(base) // one at a time: a store without its lock looks like one that was left
	if err != nil {
		return nil, err
	}
	defer all.Close()
	if err := syscall.Flock(int(all.Fd()), syscall.LOCK_EX); err != nil {
		return nil, err
	}
	sweep(base)
	d, err := os.MkdirTemp(base, "e-")
	if err != nil {
		return nil, err
	}
	s := &Store{Dir: d}
	if s.lock, err = os.OpenFile(d+".lock", os.O_CREATE|os.O_RDWR, 0o600); err == nil {
		err = syscall.Flock(int(s.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	var fs unix.Statfs_t
	if err == nil {
		err = unix.Statfs(d, &fs)
	}
	if err != nil {
		s.Remove()
		return nil, fmt.Errorf("the store of the engine: %w", err)
	}
	s.LimitMB = min(limit, fs.Bavail*uint64(fs.Bsize)/2) >> 20
	return s, nil
}

// sweep removes the stores that nobody holds.
func sweep(base string) {
	ents, _ := os.ReadDir(base)
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "e-") {
			continue
		}
		d := filepath.Join(base, e.Name())
		if l, err := os.OpenFile(d+".lock", os.O_RDWR, 0); err == nil {
			held := syscall.Flock(int(l.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil
			l.Close()
			if held {
				continue
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			continue
		}
		os.RemoveAll(d)
		os.Remove(d + ".lock")
	}
}

// Remove deletes the store.
func (s *Store) Remove() {
	os.RemoveAll(s.Dir)
	os.Remove(s.Dir + ".lock")
	if s.lock != nil {
		s.lock.Close()
	}
}

// HostPath is where a path of the sandbox is on the host; src has the host's folder for each one below /workspaces.
func HostPath(p string, src map[string]string) string {
	for at, real := range src {
		if rest, ok := strings.CutPrefix(p, at); ok && (rest == "" || rest[0] == '/') {
			return real + rest
		}
	}
	return p
}

// HostArgs are the arguments of `docker` for the engine of the host, which does not know the paths of the sandbox: the
// sources in -v, --volume and --mount become those of the host. Other paths stay: isolait does not know what they mean.
func HostArgs(args []string, cwd string, src map[string]string) []string {
	host := func(p string) string {
		if p == "." || p == ".." || strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") {
			p = filepath.Join(cwd, p)
		}
		return HostPath(p, src)
	}
	volume := func(v string) string {
		from, rest, ok := strings.Cut(v, ":")
		if !ok { // a volume without a name; the path is that in the container
			return v
		}
		return host(from) + ":" + rest
	}
	mount := func(v string) string {
		parts := strings.Split(v, ",")
		for i, p := range parts {
			if k, val, ok := strings.Cut(p, "="); ok && (k == "source" || k == "src") {
				parts[i] = k + "=" + host(val)
			}
		}
		return strings.Join(parts, ",")
	}
	out := append([]string{}, args...)
	for i := 0; i < len(out); i++ {
		a, next := out[i], i+1 < len(out)
		switch {
		case (a == "-v" || a == "--volume") && next:
			i++
			out[i] = volume(out[i])
		case a == "--mount" && next:
			i++
			out[i] = mount(out[i])
		case strings.HasPrefix(a, "--volume="):
			out[i] = "--volume=" + volume(strings.TrimPrefix(a, "--volume="))
		case strings.HasPrefix(a, "--mount="):
			out[i] = "--mount=" + mount(strings.TrimPrefix(a, "--mount="))
		case strings.HasPrefix(a, "-v") && len(a) > 2:
			out[i] = "-v" + volume(strings.TrimPrefix(a[2:], "="))
		}
	}
	return out
}

// HostSocket is the socket of the host's engine, or an error that says what is wrong with it.
func HostSocket() (string, error) {
	p := "/var/run/docker.sock"
	if h := os.Getenv("DOCKER_HOST"); h != "" {
		var ok bool
		if p, ok = strings.CutPrefix(h, "unix://"); !ok {
			return "", fmt.Errorf("DOCKER_HOST is %s; only a unix:// address can be used", h)
		}
	}
	p, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("the Docker of this machine does not run: %w", err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode()&os.ModeSocket == 0 {
		return "", fmt.Errorf("%s is not a socket", p)
	}
	return p, nil
}
