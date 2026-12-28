//go:build security

package cli

import (
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const acmecli = `#!/bin/sh
case "$1" in
login) cat ~/.config/acmecli/login; echo "token=$ACME_TOKEN";;
call) getent hosts "$2" || { echo "cannot reach $2" >&2; exit 3; };;
*) echo "ran: $*";;
esac
`

// tree is every file below dirs with what is in it.
func tree(dirs ...string) map[string]string {
	out := map[string]string{}
	for _, d := range dirs {
		filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err == nil && !e.IsDir() {
				b, _ := os.ReadFile(p)
				out[p] = string(b)
			}
			return nil
		})
	}
	return out
}

// requestBed is a session of a made-up home, with the program acmecli and its login, and the user at its terminal.
func requestBed(t *testing.T, config string) (e *e2e, start func(args ...string) (sid string, user *onPTY), run func(sid, script string) *onPTY, ends func(p *onPTY, code int, parts ...string) string) {
	t.Helper()
	e = newE2E(t)
	home := e.at("home")
	os.MkdirAll(home+"/.config/acmecli", 0o755)
	os.WriteFile(home+"/.config/acmecli/login", []byte("MADEUP-LOGIN\n"), 0o600)
	os.WriteFile(home+"/token", []byte(madeUpToken+"\n"), 0o600)
	e.env = append(e.env, "HOME="+home)
	gitProject(t, e.proj)
	os.WriteFile(filepath.Join(e.proj, ".git/info/exclude"), []byte("build/\n"), 0o644)
	os.Mkdir(filepath.Join(e.proj, "build"), 0o755)
	os.WriteFile(filepath.Join(filepath.Dir(e.bin), "acmecli"), []byte(acmecli), 0o755)
	os.MkdirAll(e.at("cfg/isolait"), 0o755)
	os.WriteFile(e.at("cfg/isolait/config"), []byte(config), 0o600)
	start = func(args ...string) (string, *onPTY) {
		t.Helper()
		out, err := e.plain(append(append([]string{"start", "-d", "--no-review"}, args...), "sh")...)
		e.requireSandbox(out, err)
		if err != nil {
			t.Fatal(err, out)
		}
		list, _ := e.plain("list")
		ids := sidRe.FindAllString(list, -1)
		sid := ids[len(ids)-1]
		user := e.onPTY("attach", sid)
		user.type_("echo the-agent\n")
		user.waitFor("the-agent")
		return sid, user
	}
	run = func(sid, script string) *onPTY { return e.onPTY("--sid", sid, "exec", "--", "sh", "-c", script) }
	ends = func(p *onPTY, code int, parts ...string) string {
		t.Helper()
		got := p.exitCode()
		<-p.done
		out := termCodes.ReplaceAllString(p.shown.String(), "")
		if got != code {
			t.Errorf("exit %d, want %d: %s", got, code, out)
		}
		for _, x := range parts {
			if !strings.Contains(out, x) {
				t.Errorf("want %q in %s", x, out)
			}
		}
		return out
	}
	return e, start, run, ends
}

// request-tools 6.2, 1.4: proposed, denied, allowed, used, one more host, known in another project.
func TestRequestAToolInARealSession(t *testing.T) {
	e, start, run, ends := requestBed(t, "")
	sid, user := start()
	watched := []string{e.at("cfg"), e.at("home")}
	before := tree(watched...)
	files := `'files = ["~/.config/acmecli/login"]'`
	ends(run(sid, "isolait whoami check tool acmecli"), 1, "isolait does not know it", "isolait request tool acmecli 'KEY = VALUE' ...")
	ends(run(sid, "isolait request tool acmecli"), 1, "REQUESTS.md")
	for set, want := range map[string]string{`'files = ["~/none"]'`: "~/none is not there", `'secret_env = { ACME_TOKEN = "touch ` + e.at("home/ran") + `" }'`: "runs on this machine: touch "} {
		p := run(sid, "isolait request tool acmecli "+set)
		user.waitFor(want)
		if !maps.Equal(tree(watched...), before) {
			t.Error("something was written or ran before the yes")
		}
		user.answer("isolait allow tool acmecli", allowKey)
		ends(p, 1, "nothing was changed")
		os.Remove(e.at("home/ran"))
	}
	p := run(sid, "isolait request tool acmecli "+files)
	user.answer("isolait allow tool acmecli", denyKey)
	ends(p, 77, "Do not ask again")
	ends(run(sid, "isolait request tool acmecli "+files), 77)
	if !maps.Equal(tree(watched...), before) {
		t.Error("something was written although nothing was allowed")
	}

	p = run(sid, "isolait request tool acmecli "+files+` 'refuse = ["auth"]' 'egress_allow = ["one.example"]' 'secret_env = { ACME_TOKEN = "cat `+e.at("home/token")+`" }' && acmecli login`)
	for _, w := range []string{"persistent, every project · ", "/isolait/tools/acmecli", "+ files = ['~/.config/acmecli/login']", "+ egress_allow = ['one.example']", "+ refuse = ['auth']", "+ secret_env = {ACME_TOKEN = 'cat ",
		"ephemeral · this session", "the agent can use ", "runs on this machine: cat ", "only with --save", "+ tool_access = {acmecli = 'ask'}"} {
		user.waitFor(w)
	}
	user.answer("isolait allow tool acmecli", allowKey)
	ends(p, 0, "granted", "MADEUP-LOGIN", "token="+madeUpToken) // and no second question
	after := tree(watched...)
	file := e.at("cfg/isolait/tools/acmecli")
	def := after[file]
	delete(after, file)
	if !maps.Equal(after, before) || !strings.Contains(def, "[secret_tool.acmecli]\n") || !strings.Contains(def, "refuse = ['auth']") {
		t.Errorf("more or less than the definition was written: %s", def)
	}
	if out := ends(run(sid, "cat ~/.config/acmecli/login; grep -rl MADE[U]P /isolait ~ /tmp 2>/dev/null; true"), 0); strings.Contains(out, "MADEUP") {
		t.Errorf("the login is in the agent's sandbox: %s", out)
	}
	ends(run(sid, "acmecli jira auth status"), 77, "refused")
	ends(run(sid, "acmecli call one.example"), 3)
	out := ends(run(sid, "acmecli call two.example"), 3, "acmecli was not let to two.example", "isolait request tool acmecli ", "one.example")
	if strings.Contains(out, "allow egress") {
		t.Errorf("a hint for the wrong sandbox: %s", out)
	}
	p = run(sid, `eval "$(acmecli call two.example 2>&1 | grep -o 'isolait request tool.*')" && acmecli call two.example`)
	user.waitFor("- egress_allow = ['one.example']")
	user.waitFor("+ egress_allow = ['one.example', 'two.example']")
	user.answer("isolait allow tool acmecli", allowKey)
	if out := ends(p, 3, "granted", "cannot reach two.example"); strings.Contains(out, "was not let") {
		t.Errorf("the host is still refused: %s", out)
	}
	ends(run(sid, "isolait request tool acmecli"), 0, "granted already")
	if out, err := e.plain("deny", "tool", "acmecli", "--sid", sid); err != nil {
		t.Error(err, out)
	}
	ends(run(sid, "isolait request tool acmecli"), 77, "off")
	e.plain("stop", sid)

	// another project: known, and not allowed before the user says so
	e.proj = e.at("other")
	os.Mkdir(e.proj, 0o755)
	gitProject(t, e.proj)
	sid, user = start()
	ends(run(sid, "acmecli login"), 127)
	ends(run(sid, "isolait whoami check tool acmecli"), 1, "isolait knows it", "isolait request tool acmecli\n")
	p = run(sid, "isolait request tool acmecli && acmecli login")
	user.answer("isolait allow tool acmecli", allowKey)
	ends(p, 0, "MADEUP-LOGIN")

	// typed by the user: no question, and the same groups
	out, err := e.plain("allow", "tool", "acmecli", "--ask-always", "--sid", sid)
	if err != nil {
		t.Error(err, out)
	}
	out, err = e.plain("allow", "tool", "acmecli", `egress_allow = ["three.example"]`, "--sid", sid)
	if err != nil || !strings.Contains(out, "persistent, every project · ~/") && !strings.Contains(out, "persistent, every project · /") || !strings.Contains(out, "+ egress_allow = ['three.example']") || !strings.Contains(out, "ephemeral · this session") {
		t.Errorf("%v %s", err, out)
	}
	if st, _ := e.plain("status", sid); !strings.Contains(st, "acmecli: ask-always, asks for each command") {
		t.Errorf("%s", st)
	}
	user.type_("\x1c:")
	user.waitFor("isolait command")
	user.type_("allow tool acmecli 'egress_allow = [\"four.example\"]'\r")
	user.waitFor("+ egress_allow = ['four.example']")
	user.type_(" ")
	p = run(sid, "acmecli x; acmecli y")
	user.answer("this command only", allowKey)
	p.waitFor("ran: x")
	user.waitFor("acmecli y")
	user.answer("acmecli y", denyKey)
	ends(p, 77, "refused this command")
	was := tree(watched...)
	for _, bad := range []string{`egress_providers = ["nope"]`, `egress_allow = ["*.github.io"]`, `files = ["~/none"]`, `secret_env = { A = "false" }`} {
		if out, err := e.plain("allow", "tool", "acmecli", bad, "--sid", sid); err == nil {
			t.Errorf("%s: %s", bad, out)
		}
	}
	if out, err := e.plain("allow", "tool", "no-such-program", "ssh_agent = false", "--sid", sid); err == nil {
		t.Errorf("a program that is not there: %s", out)
	}
	if !maps.Equal(tree(watched...), was) {
		t.Error("a command that failed wrote something")
	}
}

// request-tools 1.4: for the other questions, what the box says lasts is what changed.
func TestWhatAQuestionSaysLasts(t *testing.T) {
	e, start, run, ends := requestBed(t, "")
	lib := e.at("home/lib")
	os.Mkdir(lib, 0o755)
	sid, user := start()
	before := tree(e.at("cfg"), e.at("home"), e.proj)
	same := func(what string, but ...string) {
		t.Helper()
		now := tree(e.at("cfg"), e.at("home"), e.proj)
		for _, f := range but {
			if _, ok := now[f]; !ok {
				t.Errorf("%s: %s is not there", what, f)
			}
			delete(now, f)
		}
		if !maps.Equal(now, before) {
			t.Errorf("%s: something else changed", what)
		}
	}
	p := run(sid, "isolait request port 39111")
	user.answer("the agent can reach port 39111 of this machine", allowKey)
	ends(p, 0, "granted")
	p = run(sid, "isolait request host docs.example.com")
	user.answer("the agent can reach docs.example.com", allowKey)
	ends(p, 0, "granted")
	p = run(sid, "isolait request mount "+lib)
	user.answer("the agent can read it", allowKey)
	ends(p, 0, "granted")
	if out := termCodes.ReplaceAllString(user.shown.String(), ""); strings.Contains(out, "persistent") {
		t.Errorf("something is said to last: %s", out)
	}
	same("port, host, a folder to read")
	e.plain("unmount", "lib", "--sid", sid)

	p = run(sid, "isolait request mount --rw "+lib+" && echo x > /workspaces/lib/new")
	user.waitFor("persistent · ~/lib")
	user.answer("what the agent changes there stays", allowKey)
	ends(p, 0, "granted")
	same("a folder to write", lib+"/new")
	built := e.proj + "/build/out"
	p = run(sid, "echo x > build/out; isolait request write build")
	user.waitFor("persistent · ")
	user.waitFor("1 files added, 0 replaced, 0 deleted")
	same("before the yes", lib+"/new")
	user.answer("the agent can write there", allowKey)
	ends(p, 0, "granted")
	same("a held folder", lib+"/new", built)
	e.plain("stop", sid)
	same("the end of the session", lib+"/new", built)
}

// request-tools 1.3: the typed command says the same.
func TestAllowWriteSaysWhatLasts(t *testing.T) {
	e, start, run, ends := requestBed(t, "")
	sid, _ := start()
	ends(run(sid, "echo x > build/out"), 0)
	p := e.onPTY("--sid", sid, "allow", "write", "/workspaces/api/build")
	p.waitFor("persistent · ")
	p.waitFor("1 files added, 0 replaced, 0 deleted")
	p.waitFor("the agent can write there")
	p.type_("n\r")
	if p.exitCode() == 0 {
		t.Error("a no counts as a yes")
	}
}

// request-tools 4.1, 4.2: settings that allow a tool without a question do not hold for its definition.
func TestToolRulesAndRequests(t *testing.T) {
	e, start, run, ends := requestBed(t, "tool_access = { kubectl = \"off\", gone = \"ask\" }\n[tool_rules]\ndefault = \"no-ask\"\n[secret_tool.known]\nrefuse = [\"x\"]\n")
	os.WriteFile(filepath.Join(filepath.Dir(e.bin), "known"), []byte("#!/bin/sh\necho known-ran\n"), 0o755)
	out, err := e.plain("start", "-d", "--no-review", "sh")
	if e.requireSandbox(out, err); err != nil || !strings.Contains(out, "gone") {
		t.Errorf("no warning about a tool without a definition, or no session: %v %s", err, out)
	}
	list, _ := e.plain("list")
	e.plain("stop", sidRe.FindString(list))
	sid, user := start()
	ends(run(sid, "isolait request tool known && known"), 0, "granted", "known-ran")
	ends(run(sid, "isolait request tool kubectl"), 77, "off")
	ends(run(sid, `isolait request tool known 'refuse = ["y"]'`), 1, "secret_tool.known", "cannot be requested like this")
	p := run(sid, `isolait request tool acmecli 'files = ["~/.config/acmecli/login"]' && acmecli login`)
	user.waitFor("without a question")
	user.answer("isolait allow tool acmecli", allowKey)
	ends(p, 0, "MADEUP-LOGIN")
	long := strings.Repeat("a", 60)
	big := `isolait request tool acmecli 'egress_allow = [`
	for i := range 40 {
		big += `"` + string(rune('a'+i%26)) + long + `.example",`
	}
	said := ends(run(sid, big+`]'`), 75, "too small", "isolait allow tool acmecli 'egress_allow = [")
	_, line, _ := strings.Cut(said, "isolait allow tool ")
	line, _, _ = strings.Cut(line, "\n") // it works in a shell of the user
	c := exec.Command("sh", "-c", "isolait --sid "+sid+" allow tool "+line)
	c.Env, c.Dir = e.env, e.proj
	if out, err := c.CombinedOutput(); err != nil || !strings.Contains(string(out), "ephemeral") {
		t.Errorf("the printed line: %v %s", err, out)
	}
	ends(run(sid, "isolait whoami"), 0, "acmecli (no-ask, unlocked)")
}

// request-egress 1.1 to 1.3, 2.2: hosts in one question, and the web, until the session ends.
func TestRequestWebAccess(t *testing.T) {
	e, start, run, ends := requestBed(t, "egress_deny = [\"bad.example\"]\n")
	sid, user := start()
	before := tree(e.at("cfg"))
	ends(run(sid, "isolait whoami check host https://docs.example/a?b"), 1, "not granted: docs.example:", "isolait request host docs.example\n", "isolait request egress internet\n")
	ends(run(sid, "isolait request host docs.example bad.example"), 1, "bad.example cannot be requested")
	p := run(sid, "isolait request host https://docs.example/a someone.github.io && isolait whoami check host docs.example && isolait whoami check host someone.github.io")
	for _, w := range []string{"isolait allow egress host:docs.example host:someone.github.io", "the agent can reach docs.example", "anyone can publish on github.io", "+ egress_allow = ['docs.example', 'someone.github.io']"} {
		user.waitFor(w)
	}
	user.answer("ephemeral", allowKey)
	ends(p, 0, "granted: docs.example, someone.github.io")
	if st, _ := e.plain("status", sid); !strings.Contains(st, "allow     docs.example") || !strings.Contains(st, "someone.github.io") {
		t.Errorf("%s", st)
	}
	ends(run(sid, "isolait request host docs.example"), 0, "granted already")

	// what the user types while a question is open is stronger than the yes
	p = run(sid, "isolait request host late.example")
	user.waitFor("isolait allow egress host:late.example")
	e.plain("deny", "egress", "host:late.example", "--sid", sid)
	user.answer("the agent can reach late.example", allowKey)
	ends(p, 75, "changed the network after they were asked")
	e.plain("allow", "egress", "safe", "--sid", sid)
	p = run(sid, "isolait request egress internet")
	user.waitFor("isolait allow egress internet")
	e.plain("deny", "egress", "safe", "--sid", sid)
	user.answer("every public address", allowKey)
	ends(p, 75, "changed the network after they were asked")
	if st, _ := e.plain("status", sid); !strings.Contains(st, "egress      tool") || strings.Contains(st, "allow     late.example") {
		t.Errorf("the yes took the change back: %s", st)
	}

	p = run(sid, "isolait request egress internet && isolait whoami check host anything.example; isolait whoami check host bad.example")
	user.waitFor("every public address")
	user.waitFor("ephemeral · 15 minutes")
	user.answer("isolait allow egress internet", allowKey)
	ends(p, 1, "granted: the network level is internet now", "granted: anything.example", "not granted: bad.example")
	ends(run(sid, "isolait request egress safe"), 0, "granted already")
	if !maps.Equal(tree(e.at("cfg")), before) {
		t.Error("a request was saved")
	}
	e.plain("stop", sid)
	sid, user = start()
	ends(run(sid, "isolait whoami check host anything.example"), 1)
	p = run(sid, "isolait request egress internet")
	user.answer("isolait allow egress internet", denyKey)
	ends(p, 77, "Do not ask again")
	ends(run(sid, "isolait request egress internet"), 77)
	p = run(sid, "isolait request host a.example b.example")
	user.answer("host:a.example host:b.example", denyKey)
	ends(p, 77)
	ends(run(sid, "isolait request host b.example a.example"), 77, "Do not ask again")
	ends(run(sid, "isolait whoami check host anything.example"), 1)
}
