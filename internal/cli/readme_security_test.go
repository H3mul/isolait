//go:build security

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The README's quick start is executed as written against the real binary: every `$ isolait ...` command must
// succeed and print the documented output, with <sid>, <dir> and <age> standing for the values that vary.

type step struct {
	cmd    string
	expect []string
}

// readmeSteps returns the commands of the console blocks under the heading (the text up to the next heading).
func readmeSteps(t *testing.T, heading string) []step {
	t.Helper()
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	i := strings.Index(text, "\n"+heading+"\n")
	if i < 0 {
		t.Fatalf("no %q heading in README.md", heading)
	}
	section := text[i+len(heading)+2:]
	if j := regexp.MustCompile(`\n#+ `).FindStringIndex(section); j != nil {
		section = section[:j[0]]
	}
	block := regexp.MustCompile("(?s)```console\n(.*?)```").FindAllStringSubmatch(section, -1)
	if len(block) == 0 {
		t.Fatalf("no console block under %q", heading)
	}
	var steps []step
	for _, m := range block {
		for _, line := range strings.Split(strings.TrimRight(m[1], "\n"), "\n") {
			if strings.HasPrefix(line, "$ ") {
				steps = append(steps, step{cmd: strings.TrimPrefix(line, "$ ")})
			} else if len(steps) > 0 {
				steps[len(steps)-1].expect = append(steps[len(steps)-1].expect, line)
			}
		}
	}
	return steps
}

var sidRe = regexp.MustCompile(`[A-Za-z0-9._-]+-[0-9a-f]{4}\b`)

// normalize replaces the values that vary between runs (the project and state directories, session ids, ages) with
// the placeholders the README uses.
func normalize(lines []string, dir, state string) []string {
	var out []string
	for _, l := range lines {
		l = strings.ReplaceAll(l, dir, "<dir>")
		l = strings.ReplaceAll(l, state, "<state>")
		l = sidRe.ReplaceAllString(l, "<sid>")
		l = regexp.MustCompile(`saved, \S+ on disk`).ReplaceAllString(l, "saved, <size> on disk")
		f := strings.Fields(l)
		for i, x := range f {
			if regexp.MustCompile(`^\d+[smhd]$`).MatchString(x) {
				f[i] = "<age>"
			}
		}
		l = strings.Join(f, " ")
		if l == "" || strings.HasPrefix(l, "limits") || strings.HasPrefix(l, "seccomp") || strings.HasPrefix(l, "masked") { // limits depend on the host's systemd; the denied count on the build
			continue
		}
		out = append(out, l)
	}
	return out
}

// readmeHarness builds the binary and sets up a private project, state, config and runtime directory and a home
// directory (HOME), so the README's commands run as a user would run them without touching the real home.
func readmeHarness(t *testing.T) (run func(string) (string, error), proj, short string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	must(os.Mkdir(bin, 0o755))
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "isolait"), "../..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	short, err := os.MkdirTemp("", "iso") // short, private paths: the control socket path has a length limit
	must(err)
	t.Cleanup(func() { os.RemoveAll(short) })
	for _, d := range []string{"rt", "state", "cfg", "home"} {
		must(os.Mkdir(filepath.Join(short, d), 0o700))
	}
	proj = filepath.Join(short, "api")
	must(os.Mkdir(proj, 0o755))
	proj, _ = filepath.EvalSymlinks(proj)
	if out, err := exec.Command("git", "init", "-q", proj).CombinedOutput(); err != nil { // the README recommends git
		t.Fatalf("git init: %v\n%s", err, out)
	}
	env := append(os.Environ(),
		"PATH="+bin+":"+os.Getenv("PATH"),
		"HOME="+filepath.Join(short, "home"),
		"XDG_RUNTIME_DIR="+filepath.Join(short, "rt"),
		"XDG_STATE_HOME="+filepath.Join(short, "state"),
		"XDG_CONFIG_HOME="+filepath.Join(short, "cfg"))
	run = func(command string) (string, error) {
		c := exec.Command("bash", "-c", command)
		c.Dir, c.Env = proj, env
		out, err := c.CombinedOutput()
		return string(out), err
	}
	t.Cleanup(func() { // never leave a session behind, whatever happened
		out, _ := run("isolait list")
		for _, id := range sidRe.FindAllString(out, -1) {
			run("isolait stop " + id)
		}
	})
	return run, proj, short
}

var toolRoots = regexp.MustCompile(`(?m)^(tool roots\s+).*$`)

// runSteps executes the commands of a README section against the binary and compares each output with the README.
func runSteps(t *testing.T, heading string, run func(string) (string, error), proj, short string) {
	t.Helper()
	var sid string
	for _, s := range readmeSteps(t, heading) {
		command := strings.ReplaceAll(s.cmd, "<sid>", sid)
		out, err := run(command)
		if err != nil {
			if strings.Contains(out, "operation not permitted") || strings.Contains(out, "prerequisite") {
				t.Skipf("this host cannot run sandboxes: %s", out)
			}
			t.Fatalf("`%s` failed: %v\n%s", s.cmd, err, out)
		}
		if strings.HasPrefix(command, "isolait start") {
			sid = sidRe.FindString(out)
			if sid == "" {
				t.Fatalf("no session id in the output of `%s`:\n%s", command, out)
			}
		}
		out = toolRoots.ReplaceAllString(out, "${1}none") // the agents that this machine has
		got := normalize(strings.Split(out, "\n"), proj, filepath.Join(short, "state"))
		want := normalize(s.expect, "<never>", "<never>")
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("`%s` output differs from the README.\n--- documented\n%s\n--- actual\n%s", s.cmd, strings.Join(want, "\n"), strings.Join(got, "\n"))
		}
	}
}

func TestReadmeQuickStartRunsAsWritten(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	run, proj, short := readmeHarness(t)
	runSteps(t, "## Quick start", run, proj, short)
}

// The profile worked examples in the README run as written too, against the same kind of host.
func TestReadmeProfileExamplesRunAsWritten(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	run, proj, short := readmeHarness(t)
	runSteps(t, "#### Worked examples", run, proj, short)
}

// isolait-mvp 1.1: the profile without prompts reaches the home of the session, and never the user's own.
func TestReadmeProfileWithoutPrompts(t *testing.T) {
	run, proj, short := readmeHarness(t)
	runSteps(t, "#### An agent without permission prompts", run, proj, short)
	files := ".claude/settings.json .config/opencode/opencode.json"
	if out, err := run("isolait start -d --profile noprompts sh -c 'cd; cat " + files + " > /workspaces/api/seen; sleep 60'"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var seen string
	for i := 0; i < 50 && !strings.Contains(seen, "}\n{"); i++ {
		b, _ := os.ReadFile(filepath.Join(proj, "seen"))
		seen = string(b)
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(seen, `"bypassPermissions"`) || !strings.Contains(seen, `"permission": "allow"`) {
		t.Errorf("the session's home lacks the settings: %q", seen)
	}
	if out, _ := run("isolait status"); !strings.Contains(out, "mcp-proxy.anthropic.com") {
		t.Errorf("the connectors are not denied:\n%s", out)
	}
	if out, _ := run("ls -A ~"); strings.TrimSpace(out) != "" {
		t.Errorf("the user's own home was changed: %s", out)
	}
}
