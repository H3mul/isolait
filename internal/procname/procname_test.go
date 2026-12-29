package procname

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestMain is also the process under test, which needs the arguments that the kernel gave it.
func TestMain(m *testing.M) {
	if os.Getenv("PROCNAME_TEST") == "" {
		os.Exit(m.Run())
	}
	show := func() {
		b, _ := os.ReadFile("/proc/self/cmdline")
		os.Stdout.WriteString(strings.ReplaceAll(string(b), "\x00", "|") + "\n")
	}
	Keep()
	for _, n := range []string{"", "claude", "bash", strings.Repeat("x", 100), ""} {
		Set(n)
		show()
	}
	os.Stdout.WriteString(strings.Join(os.Args[1:], "|") + "|\n")
	os.Exit(0)
}

func TestSet(t *testing.T) {
	c := exec.Command("/proc/self/exe", "start", "", "sh")
	c.Args[0] = "isolait"
	c.Env = []string{"PROCNAME_TEST=1", "OTHER=value"}
	out, err := c.CombinedOutput()
	want := "isolait|start||sh|\nclaude|\nbash|\n" + strings.Repeat("x", len("isolait|start||sh|")-2) + "|\nisolait|start||sh|\nstart||sh|\n"
	if err != nil || string(out) != want {
		t.Errorf("%v\n%s\nwant\n%s", err, out, want)
	}
}
