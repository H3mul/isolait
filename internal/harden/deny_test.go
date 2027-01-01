package harden

import (
	"encoding/binary"
	"syscall"
	"testing"
)

// run interprets the program for one seccomp_data{nr, arch, first and second argument} and returns the errno it returns (0 = allow).
func run(t *testing.T, prog []byte, nr, arch, arg uint32, second ...uint32) syscall.Errno {
	t.Helper()
	var a uint32
	for pc := 0; pc < len(prog)/8; pc++ {
		code := binary.NativeEndian.Uint16(prog[pc*8:])
		jt, jf := prog[pc*8+2], prog[pc*8+3]
		k := binary.NativeEndian.Uint32(prog[pc*8+4:])
		switch code {
		case bpfLdAbs:
			a = map[uint32]uint32{0: nr, 4: arch, 16: arg, 24: append(second, 0)[0]}[k]
		case bpfJeq, bpfJset:
			ok := a == k
			if code == bpfJset {
				ok = a&k != 0
			}
			if ok {
				pc += int(jt)
			} else {
				pc += int(jf)
			}
		case bpfRet:
			if k == retAllow {
				return 0
			}
			return syscall.Errno(k & 0xffff)
		default:
			t.Fatalf("unknown opcode %#x", code)
		}
	}
	t.Fatal("program fell off the end")
	return 0
}

func TestDenyProgram(t *testing.T) {
	p := DenyProgram([]Deny{{Nr: 250, Errno: syscall.EPERM}, {Nr: 41, Errno: syscall.EPERM, Arg: 40}, {Nr: 425, Errno: syscall.ENOSYS}})
	for _, c := range []struct {
		name     string
		nr, arch uint32
		arg      uint32
		want     syscall.Errno
	}{
		{"denied", 250, auditArch, 0, syscall.EPERM},
		{"rule after an argument rule", 425, auditArch, 40, syscall.ENOSYS},
		{"allowed", 1, auditArch, 40, 0},
		{"denied argument", 41, auditArch, 40, syscall.EPERM},
		{"another argument", 41, auditArch, 2, 0},
		{"foreign architecture", 1, 0x40000003, 0, syscall.EPERM},
		{"x32 bit", 1 | x32Bit, auditArch, 0, syscall.EPERM},
	} {
		if x32Bit == 0 && c.name == "x32 bit" {
			continue
		}
		if got := run(t, p, c.nr, c.arch, c.arg); got != c.want {
			t.Errorf("%s: got errno %d, want %d", c.name, got, c.want)
		}
	}
}

// docker-tool 2.1: a rule about one bit of the second argument.
func TestDenyFlag(t *testing.T) {
	p := DenyProgram([]Deny{{Nr: 317, Errno: syscall.EINVAL, Flag: 8}, {Nr: 425, Errno: syscall.ENOSYS}})
	for _, c := range []struct {
		nr, first, second uint32
		want              syscall.Errno
	}{{317, 1, 8, syscall.EINVAL}, {317, 1, 8 | 1, syscall.EINVAL}, {317, 8, 0, 0}, {317, 1, 1, 0}, {425, 0, 8, syscall.ENOSYS}, {425, 0, 0, syscall.ENOSYS}, {1, 0, 8, 0}} {
		if got := run(t, p, c.nr, auditArch, c.first, c.second); got != c.want {
			t.Errorf("%+v: errno %d", c, got)
		}
	}
}
