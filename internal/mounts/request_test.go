package mounts

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// request-mounts 1.2, 1.4.
func TestWhatCanBeRequested(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home/me")
	mk := func(p string) string {
		p = filepath.Join(home, p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, nil, 0o644)
		return p
	}
	for _, p := range []string{"dev/lib/a.txt", "dev/lib/.env.d/x", "dev/lib/.isolait/config", ".ssh/config", ".config/gh/hosts", "dotfiles/ssh_config", "dev/key.pem", "dev/ID.PEM", "dev/old/.ssh/x", "state/isolait/log", "notes.txt"} {
		mk(p)
	}
	link := func(to, from string) { os.Symlink(filepath.Join(home, to), filepath.Join(home, from)) }
	link("dev/lib", "dev/tolib")
	link(".ssh", "dev/tossh")
	link("dotfiles/ssh_config", ".sshlink")
	syscall.Mkfifo(filepath.Join(home, "dev/pipe"), 0o600)
	if l, err := net.Listen("unix", filepath.Join(home, "dev/sock")); err == nil {
		defer l.Close()
	}
	own := []string{filepath.Join(home, "state/isolait"), filepath.Join(home, "missing")}
	cred := func(n string) bool { return strings.HasSuffix(n, ".pem") }
	for p, want := range map[string]string{
		"dev/lib": "dev/lib", "dev/lib/a.txt": "dev/lib/a.txt", "dev/tolib": "dev/lib", "dev/lib/.env.d": "dev/lib/.env.d", "notes.txt": "notes.txt", "dev/": "dev", "dev/../dev/lib": "dev/lib",
		"": "", "..": "", "../..": "", ".ssh": "", ".ssh/config": "", ".config": "", ".config/gh/hosts": "", "dev/tossh": "", "dev/tossh/config": "", ".sshlink": "",
		"dev/key.pem": "", "dev/ID.PEM": "", "dev/old/.ssh": "", "dev/lib/.isolait/config": "", "state": "", "state/isolait": "", "state/isolait/log": "", "dev/pipe": "", "dev/sock": "", "nothing": "", "notes.txt/x": "",
	} {
		s, err := Requestable(filepath.Join(home, p), home, own, cred)
		switch {
		case want == "" && err != errNotByRequest:
			t.Errorf("%s: %+v %v", p, s, err)
		case want != "" && (err != nil || s.Path != filepath.Join(home, want) || s.Dir != !strings.HasSuffix(want, ".txt") || s.Windows):
			t.Errorf("%s: %+v %v", p, s, err)
		}
	}
	for _, p := range []string{"/", "/proc/self", "/proc/self/root" + home + "/dev/lib", "/sys", "/dev/null", "/dev", "/run", "/tmp", "/root", "/boot", filepath.Dir(home)} {
		if s, err := Requestable(p, home, own, cred); err != errNotByRequest {
			t.Errorf("%s: %+v %v", p, s, err)
		}
	}
	if s, err := Requestable("/usr/share", home, own, cred); err != nil || !s.Dir {
		t.Errorf("/usr/share: %v", err)
	}
	// a drive of Windows, without the drive: the names are judged before anything is opened
	for _, p := range []string{"/mnt/c", "/mnt/c/Users", "/mnt/c/users/me", "/mnt/c/Users/me/appdata/x", "/mnt/c/Users/me/APPDAT~1", "/mnt/c/Users/me/AppData./x"} {
		if openPath(p, home, own) {
			t.Errorf("%s", p)
		}
	}
}
