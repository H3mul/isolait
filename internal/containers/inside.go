package containers

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	shimDir = "/run/isolait"                // first in the PATH of dockerd: the runc that works here
	oldRunc = "/usr/local/lib/isolait/runc" // one that the user installed for this tool only
	useRunc = "1.6.0"                       // the last that works in a gVisor with the fault
)

var runcSums = map[string]string{
	"amd64": "84da88622bbfa6dcccf52262ef52e81847ff5831190be71fdc7db1358bd199a4",
	"arm64": "604f08e0fabd63a58853210cee48f1edd16aa79bbef15a1a7d8f07f9f4fe2f72",
}

// Main is the first program in gVisor: it makes ready what dockerd needs and becomes dockerd. It returns only an error.
func Main() error {
	system, err := exec.LookPath("runc")
	if err != nil {
		return err
	}
	version, err := exec.Command(system, "--version").Output()
	if err != nil {
		return fmt.Errorf("runc --version: %w", err)
	}
	fixed, err := entersMounts()
	if err != nil {
		return err
	}
	_, oldErr := os.Stat(oldRunc)
	runc, err := pickRunc(fixed, system, string(version), oldErr == nil)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		return err
	}
	links := map[string]string{"runc": runc}
	for _, n := range []string{"iptables", "ip6tables"} { // gVisor knows the older interface only
		if p, err := exec.LookPath(n + "-legacy"); err == nil {
			links[n] = p
		}
	}
	for n, to := range links {
		if err := os.Symlink(to, filepath.Join(shimDir, n)); err != nil {
			return err
		}
	}
	args := []string{"dockerd", "--iptables=false", "--ip6tables=false"}
	mtu, err := network()
	if err != nil {
		return err
	}
	bin, err := exec.LookPath("dockerd")
	if err != nil {
		return err
	}
	return syscall.Exec(bin, append(args, fmt.Sprintf("--mtu=%d", mtu)), os.Environ())
}

// network lets the containers' networks out through the one interface, as gVisor's own start-dockerd.sh does.
func network() (mtu int, err error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return 0, err
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			return 0, err
		}
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil {
				continue
			}
			if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
				return 0, err
			}
			for _, proto := range []string{"tcp", "udp"} {
				if out, err := exec.Command("iptables-legacy", "-t", "nat", "-A", "POSTROUTING", "-o", i.Name, "-j", "SNAT", "--to-source", n.IP.String(), "-p", proto).CombinedOutput(); err != nil {
					return 0, fmt.Errorf("iptables-legacy: %w: %s", err, out)
				}
			}
			return i.MTU, nil
		}
	}
	return 0, errors.New("there is no network interface")
}

// entersMounts mounts a tmpfs over a folder and says whether the kernel enters it as Linux does; see entersMountOn.
func entersMounts() (bool, error) {
	d, err := os.MkdirTemp("", "mount-")
	if err != nil {
		return false, err
	}
	below, err := os.Open(d)
	if err != nil {
		return false, err
	}
	defer below.Close()
	if err := unix.Mount("tmpfs", d, "tmpfs", 0, ""); err != nil {
		return false, fmt.Errorf("mounting a tmpfs: %w", err)
	}
	defer unix.Unmount(d, unix.MNT_DETACH)
	return entersMountOn(below, d)
}

// entersMountOn says whether ".." from below, with below as the root of the lookup, leads to what is mounted over it at
// path. runc finds its mounts like this since the fix for CVE-2026-151720. gVisor stays on the folder below
// (CheckRoot in pkg/sentry/vfs/resolving_path.go, seen in release-20261230.0).
func entersMountOn(below *os.File, path string) (bool, error) {
	fd, err := unix.Openat2(int(below.Fd()), "..", &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT})
	if err != nil {
		return false, nil // runc's second way meets the same code
	}
	defer unix.Close(fd)
	var got, want unix.Stat_t
	if err := unix.Fstat(fd, &got); err != nil {
		return false, err
	}
	if err := unix.Stat(path, &want); err != nil {
		return false, err
	}
	return got.Dev == want.Dev && got.Ino == want.Ino, nil
}

var runcVersion = regexp.MustCompile(`runc version v?(\d+)\.(\d+)\.(\d+)`)

// looksUp says whether a runc finds its mounts with the lookup of entersMountOn. One that does not say its version does.
func looksUp(version string) bool {
	m := runcVersion.FindStringSubmatch(version)
	if m == nil {
		return true
	}
	n := func(i int) int { v, _ := strconv.Atoi(m[i]); return v }
	major, minor, patch := n(1), n(2), n(3)
	first, listed := map[int]int{4: 5, 5: 4, 6: 1}[minor] // the first patch release that has the fix
	switch {
	case major != 1:
		return major > 1
	case listed:
		return patch >= first
	}
	return minor > 6
}

// pickRunc chooses the runc of the engine: the system's where it works, else the older one that the user installed.
func pickRunc(fixed bool, system, version string, haveOld bool) (string, error) {
	switch {
	case fixed || !looksUp(version):
		return system, nil
	case haveOld:
		return oldRunc, nil
	}
	sum := runcSums[runtime.GOARCH]
	return "", fmt.Errorf("this runc cannot mount folders in this gVisor. Install %s beside it, for this tool only, on the user's machine: "+
		"curl -fLo /tmp/runc https://github.com/opencontainers/runc/releases/download/v%s/runc.%s && echo '%s  /tmp/runc' | sha256sum -c && sudo install -D -m 755 /tmp/runc %s",
		useRunc, useRunc, runtime.GOARCH, sum, oldRunc)
}
