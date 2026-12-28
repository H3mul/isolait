package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/relay"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// forShell is what the shell is offered: the words, and the number that says how it goes on.
func forShell(t *testing.T, d deps, args ...string) (words []string, how string) {
	t.Helper()
	out, err := run(t, d, append([]string{"__complete"}, args...)...)
	if err != nil {
		t.Fatalf("%q: %v", args, err)
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, ":") {
			return words, l
		}
		w, _, _ := strings.Cut(l, "\t")
		words = append(words, w)
	}
	t.Fatalf("%q: %s", args, out)
	return nil, ""
}

func lines(s []relay.Suggestion) (out []string) {
	for _, x := range s {
		out = append(out, x.Line)
	}
	return out
}

// leader-command 3.1: every command and flag that takes a value has its suggestions, or is known to have none.
func TestEveryNameHasSuggestions(t *testing.T) {
	d, _ := testDeps(t)
	root := rootWith(d)
	args, flags := argNames(d), flagNames(d)
	free := []string{"start", "resume", "exec", "whoami check", "request"} // a program of the user, or for agents
	flag := regexp.MustCompile(`\[?--?\w[\w-]*( \w+)?(\.\.\.)?\]?|\[flags\]|[|\[\] ]`)
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		at := strings.TrimPrefix(strings.TrimPrefix(c.CommandPath(), "isolait"), " ")
		if c.Hidden || at == "netd" {
			return
		}
		takes := flag.ReplaceAllString(strings.TrimPrefix(c.Use, c.Name()), "") != ""
		_, has := args[at]
		if delete(args, at); takes != has && !slices.Contains(free, at) {
			t.Errorf("%q takes a name: %v; has suggestions: %v", c.Use, takes, has)
		}
		c.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) {
			_, has := flags[at+" --"+f.Name]
			if delete(flags, at+" --"+f.Name); f.NoOptDefVal == "" && !has {
				t.Errorf("%s --%s has no suggestions", at, f.Name)
			}
		})
		for _, s := range c.Commands() {
			walk(s)
		}
	}
	walk(root)
	delete(flags, " --sid")
	if len(args)+len(flags) > 0 {
		t.Errorf("no such commands: %v %v", args, flags)
	}
}

func TestSuggestionsInTheShell(t *testing.T) {
	d, base := testDeps(t)
	dir := t.TempDir() + "/p"
	os.Mkdir(dir, 0o755)
	t.Chdir(dir)
	const files, dirs, only, more = ":0", ":16", ":4", ":6"
	for _, c := range []string{"attach", "unmount", "deny port", "deny egress", "deny tool", "allow write", "deny write"} {
		if w, how := forShell(t, d, append(strings.Fields(c), "")...); len(w) > 0 || how != only {
			t.Errorf("%s without a session: %q %s", c, w, how)
		}
	}
	if w, _ := forShell(t, d, "allow", "tool", ""); !slices.Contains(w, "gh") {
		t.Errorf("without a session: %q", w)
	}
	id := fakeSession(t, base, dir)
	os.MkdirAll(base+"/cfg/profiles/work", 0o755)
	for c, want := range map[string]string{
		"attach |": id, "status |": id, "stop |": id, "egress log |": id, "status --sid |": id, "attach " + id + " |": "", "attach zz|": "",
		"unmount |": "", "deny port |": "8080", "deny port 80|": "8080", "allow port |": "",
		"allow write |": ".git/config", "deny write |": ".envrc", "deny tool |": "", "approve |": "request",
		"start --profile |": "default work", "profile push |": "default work", "profile create |": "", "start --egress |": "internet lan learn safe tool",
		"egress suggest --for |": "safe tool", "profile push --prefer |": "declared live", "start --egress-allow |": "",
		"allow egress in|": "internet", "resume --sid |": "",
	} {
		args := strings.Split(c, " ")
		args[len(args)-1] = strings.TrimSuffix(args[len(args)-1], "|")
		w, how := forShell(t, d, args...)
		if slices.Sort(w); strings.Join(w, " ") != want || how != only {
			t.Errorf("%s: %q %s, want %q", c, w, how, want)
		}
	}
	for c, want := range map[string]string{"allow egress ho": more, "mount ": files, "review ": dirs, "workspace edit ": dirs, "workspace restore x ": dirs, "mount a ": only, "review a ": only} {
		if _, how := forShell(t, d, strings.Split(c, " ")...); how != want {
			t.Errorf("%s: %s, want %s", c, how, want)
		}
	}
	for c, want := range map[string]string{"allow tool ": "gh", "allow egress ": "anthropic", "start --egress-provider ": "anthropic"} {
		if w, _ := forShell(t, d, strings.Split(c, " ")...); !slices.Contains(w, want) {
			t.Errorf("%s: no %s in %q", c, want, w)
		}
	}
	// the mounts of the session that --sid names; without it, those of the last one
	other := fakeSession(t, base, "/work/q")
	for sid, want := range map[string]string{id: "", other: "p"} {
		if w, _ := forShell(t, d, "unmount", "--sid", sid, ""); strings.Join(w, " ") != want {
			t.Errorf("mounts of %s: %q", sid, w)
		}
	}
	if _, err := os.Stat(base + "/state"); err == nil {
		t.Error("a suggestion wrote into the state directory")
	}
}

// leader-command 3.2: the leader prompt offers what works in it, and each word is read back as it is.
func TestSuggestionsInThePrompt(t *testing.T) {
	d, base := testDeps(t)
	id := fakeSession(t, base, "/work/p")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(home)
	for _, n := range []string{"Docs", "my dir", ".hidden", "it's", "~", "esc\x1b[2J"} {
		os.Mkdir(filepath.Join(home, n), 0o755)
	}
	os.WriteFile(home+"/file", nil, 0o644)
	os.Symlink(home+"/Docs", home+"/link")
	get := suggester(d, id)

	top := lines(get("s"))
	for _, no := range []string{"start", "resume", "attach", "exec", "profile", "review", "request", "help", "completion", "_tools", "daemon"} {
		if slices.Contains(top, no) {
			t.Errorf("%s does not work in the prompt", no)
		}
	}
	for line, want := range map[string]string{
		"": "", "  ": "", "nonsense ": "", "start ": "", "profile push ": "", "isolait deny p": "isolait deny egress|isolait deny port|isolait deny tool|isolait deny write",
		"deny port ": "deny port 8080", "deny port 80": "deny port 8080", "deny  port  8": "deny  port  8080", "stop ": "stop " + id,
		"allow write --yes .g": "allow write --yes .git/config", "allow 'por": "", "mount a\\": "", "mount a ": "", "nonsense x --y ": "",
		"mount D": "mount Docs/", "mount ~/d": "mount ~/Docs/", "mount --ro ~/m": `mount --ro ~/my\ dir/`, "mount my\\ d": `mount my\ dir/`, "mount .": "mount .hidden/",
		"mount ~/f": "mount ~/file", "mount l": "mount link/", "review ": "", "mount 'my dir'/": "", "mount /nowhere/": "", "mount --as ": "",
		"unmount --f": "unmount --force|unmount --help|unmount --save",
	} {
		got := strings.Join(lines(get(line)), "|")
		if strings.HasPrefix(line, "unmount --") {
			got = strings.ReplaceAll(got, "|unmount --help", "")
			want = strings.ReplaceAll(want, "|unmount --help", "")
			got = strings.ReplaceAll(got, "|unmount --sid", "")
		}
		if got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
	for _, s := range get("mount ~/") {
		words, err := tokenize(s.Line)
		if err != nil || len(words) != 2 || strings.TrimSuffix(words[1], "/") != filepath.Join(home, s.Word) {
			t.Errorf("%q is read back as %q, %v", s.Line, words, err)
		}
	}
	if w, _ := tokenize(lines(get("mount ~"))[0]); w[1] != "~/" { // the folder with this name, not the home
		t.Errorf("%q", w)
	}
	for _, s := range get("st") {
		if s.Line == "status" && !strings.HasPrefix(s.About, "Show a session's state") {
			t.Errorf("%+v", s)
		}
	}
}

// What the user types for the session of the prompt, and what is run, is about that session.
func TestSuggestionsForTheSessionOfThePrompt(t *testing.T) {
	d, base := testDeps(t)
	q := fakeSession(t, base, "/work/q")
	fakeSession(t, base, "/work/p")
	if got := lines(suggester(d, q)("unmount ")); strings.Join(got, "|") != "unmount p" {
		t.Errorf("%q", got)
	}
	for _, line := range []string{"allow egress ho", "deny port 8"} {
		if got := suggester(d, q)(line); len(got) == 0 {
			t.Errorf("nothing for %q", line)
		}
	}
}

func TestCompletionScripts(t *testing.T) {
	d, _ := testDeps(t)
	for _, sh := range []string{"bash", "zsh", "fish"} {
		script, err := run(t, d, "completion", sh)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := exec.LookPath(sh); err != nil {
			t.Logf("no %s here", sh)
			continue
		}
		c := exec.Command(sh, "-n", "/dev/stdin")
		c.Stdin = strings.NewReader(script)
		if out, err := c.CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s", sh, err, out)
		}
	}
}

// leader-command 3.6: the commands of the prompt are kept with the record of the session, for the user alone, and go with it.
func TestTheHistoryOfThePrompt(t *testing.T) {
	d, base := testDeps(t)
	p, err := d.paths()
	if err != nil {
		t.Fatal(err)
	}
	wd := t.TempDir()
	note := func(id string, c changes) string {
		c.Workdir = wd
		if err := noteStart(p, id, c); err != nil {
			t.Fatal(err)
		}
		file, _ := changesFile(p, wd, id)
		return file
	}
	say := func(file string, lines ...string) {
		for _, l := range lines {
			if got := remembering(file, func(l string) string { return "ran " + l })(l); got != "ran "+l {
				t.Errorf("%q", got)
			}
		}
	}
	gone := func(what, file string) {
		t.Helper()
		if _, err := os.Stat(historyFile(file)); !os.IsNotExist(err) {
			t.Errorf("%s: the history is still there: %v", what, err)
		}
	}

	a, b := note("a-0001", changes{}), note("a-0002", changes{})
	say(a, "status", "status", " nonsense ", "status")
	if got := promptHistory(a); strings.Join(got, "|") != "status|nonsense|status" {
		t.Errorf("%q", got)
	}
	if got := promptHistory(b); len(got) > 0 {
		t.Errorf("another session has %q", got)
	}
	if fi, err := os.Stat(historyFile(a)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", fi, err)
	}
	// the end of a session that can be resumed leaves it, and the list of ended sessions does not take it for a record
	takeUnsaved(p, wd, "a-0001")
	if all, _, err := endedSessions(p, base); err != nil || len(all) != 2 || len(promptHistory(a)) != 3 {
		t.Errorf("%v %v %q", all, err, promptHistory(a))
	}
	for range maxHistory {
		say(a, "list", "stop")
	}
	if n := len(promptHistory(a)); n != maxHistory {
		t.Errorf("%d commands", n)
	}

	old := time.Now().Add(-keepRecords - time.Hour)
	os.Chtimes(a, old, old)
	dropOldRecords(p, base)
	gone("an old record", a)
	say(b, "list")
	dropRecord(p, wd, "a-0002")
	gone("a dropped record", b)
	c := note("a-0003", changes{Throwaway: true})
	say(c, "list")
	takeUnsaved(p, wd, "a-0003")
	gone("a throwaway session", c)
	say(c, "late")
	gone("a command after the end", c)
	e := note("a-0004", changes{})
	say(e, "list")
	if out, err := run(t, d, "workspace", "forget", wd, "--yes"); err != nil {
		t.Error(out, err)
	}
	gone("a forgotten project", e)
	t.Chdir(t.TempDir())
	os.WriteFile(".history", []byte("from the agent\n"), 0o600)
	say("", "status") // a session without a record
	if b, _ := os.ReadFile(".history"); string(b) != "from the agent\n" {
		t.Errorf("a file of the project was changed: %q", b)
	}
	if got := promptHistory(""); got != nil {
		t.Errorf("%q", got)
	}
}
