package sandbox

import (
	"slices"
	"syscall"
	"testing"

	"github.com/H3mul/isolait/internal/harden"
	"golang.org/x/sys/unix"
)

func TestEveryDeniedSyscallResolves(t *testing.T) {
	if _, err := seccompDenies(false); err != nil {
		t.Fatal(err)
	}
	// absent must be real: a name listed as absent that does resolve means the table is stale
	for n := range absentSyscalls {
		if _, ok := syscallNumbers[n]; ok {
			t.Errorf("%s is marked absent but resolves on this architecture", n)
		}
	}
}

func TestMisspeltSyscallIsAnError(t *testing.T) {
	denyTable[0].names = append(denyTable[0].names, "keyctll")
	defer func() { denyTable[0].names = denyTable[0].names[:3] }()
	if _, err := seccompDenies(false); err == nil {
		t.Fatal("a misspelt name was accepted")
	}
}

// docker-tool 2.1: the engine's sandbox lacks four entries of the list and has one rule more; every other has all of it.
func TestEngineFilter(t *testing.T) {
	all, err := seccompDenies(false)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := seccompDenies(true)
	if err != nil {
		t.Fatal(err)
	}
	has := func(l []harden.Deny, d harden.Deny) bool { return slices.Contains(l, d) }
	var gone []uint32
	for _, d := range all {
		if d.Flag != 0 {
			t.Errorf("the plain list has the rule about listeners")
		}
		if !has(eng, d) {
			gone = append(gone, d.Nr)
		}
	}
	want := []uint32{syscallNumbers["mount"], syscallNumbers["umount2"], syscallNumbers["pivot_root"], syscallNumbers["mount_setattr"]}
	slices.Sort(gone)
	slices.Sort(want)
	if !slices.Equal(gone, want) {
		t.Errorf("the engine's list lacks %v, not %v", gone, want)
	}
	if len(eng) != len(all)-len(want)+1 || !has(eng, harden.Deny{Nr: unix.SYS_SECCOMP, Errno: syscall.EINVAL, Flag: unix.SECCOMP_FILTER_FLAG_NEW_LISTENER}) {
		t.Errorf("the engine's list has %d rules, the plain one %d", len(eng), len(all))
	}
	if !slices.Contains(hardening(Spec{}), "--disable-userns") || slices.Contains(hardening(Spec{Engine: true}), "--disable-userns") {
		t.Error("--disable-userns is in the wrong sandbox")
	}
}
