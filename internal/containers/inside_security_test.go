//go:build security

package containers

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// docker-tool 2.5: Linux enters what is mounted over the root of a lookup, as runc expects.
func TestLinuxEntersMounts(t *testing.T) {
	if os.Getenv("TEST_ENTERS") != "" {
		ok, err := entersMounts()
		t.Logf("enters: %v %v", ok, err)
		return
	}
	c := exec.Command(os.Args[0], "-test.run=TestLinuxEntersMounts", "-test.v")
	c.Env = append(os.Environ(), "TEST_ENTERS=1")
	c.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS, UidMappings: []syscall.SysProcIDMap{{HostID: os.Getuid(), Size: 1}}, GidMappings: []syscall.SysProcIDMap{{HostID: os.Getgid(), Size: 1}}}
	out, err := c.CombinedOutput()
	if err != nil {
		t.Skipf("no user namespace here: %v %s", err, out)
	}
	if !strings.Contains(string(out), "enters: true <nil>") {
		t.Errorf("%s", out)
	}
}
