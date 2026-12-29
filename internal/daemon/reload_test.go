package daemon

import (
	"strings"
	"testing"
)

// agent-name 1.1: the name comes from the sandbox.
func TestProgName(t *testing.T) {
	long := strings.Repeat("a", 32)
	for in, want := range map[string]string{"claude": "claude", "/usr/bin/python3.12": "python3.12", "-bash": "bash", "g++": "g++", long: long, long + "a": "",
		"a b": "", "a\x1b[2J": "", "a\n": "", "é": "", "": "", "/usr/": "", "nginx: master process /usr/bin/x y": "", "$(x)": ""} {
		if got := progName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
