package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/pty"
)

// setupHome makes a home with a Claude Code and an OpenCode setup, state that must not travel, and traps.
func setupHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	files := map[string]string{
		".claude.json":                                    `{"mcpServers": {"docs": {"command": "docs-mcp"}}, "projects": {"/secret/project": {"mcpServers": {"p": {}}}}, "oauthAccount": {"emailAddress": "me@example.com"}}`,
		".claude/settings.json":                           `{"model": "opus", "hooks": {"Stop": []}, "permissions": {"deny": ["Bash(rm:*)"]}, "sandbox": {"enabled": true, "x": 1}}`,
		".claude/CLAUDE.md":                               "be nice\n",
		".claude/skills/one/SKILL.md":                     "one\n",
		".claude/skills/one/auth.json":                    "LOGIN\n",
		".claude/skills/one/server.key":                   "LOGIN\n",
		".claude/plugins/installed_plugins.json":          `{"plugins": {}}`,
		".claude/plugins/cache/m/p/1.0/plugin.json":       "{}",
		".claude/plugins/cache/m/p/1.0/cacert.pem":        "a public certificate\n",
		".claude/skills/one/.env":                         "K=1\n",
		".claude/skills/one/conf.yaml":                    "authorization: x\n",
		".claude/plugins/cache/m/p/1.0/auth.json":         "LOGIN\n",
		".claude/plugins/known_marketplaces.json":         "{}",
		".claude/.credentials.json":                       "LOGIN\n",
		".claude/history.jsonl":                           "HISTORY\n",
		".claude/projects/p/t.jsonl":                      "HISTORY\n",
		".claude/my-hooks/hook.sh":                        "#!/bin/sh\n",
		".config/opencode/opencode.jsonc":                 "{\n  // mine\n  \"model\": \"x\"\n}\n",
		".config/opencode/service.json":                   `{"password": "LOGIN"}`,
		".config/opencode/provider.json":                  `{"options": {"apiKey": "k"}}`,
		".config/opencode/node_modules/left-pad/index.js": "x\n",
		".config/opencode/skills/two/SKILL.md":            "two\n",
		".gitconfig":                                      "[user]\n\tname = Made Up\n\temail = made-up@example.com\n[include]\n\tpath = ~/.gitconfig.local\n",
		".ssh/key":                                        "LOGIN\n",
		"dev/linked/SKILL.md":                             "linked\n",
	}
	for f, c := range files {
		p := filepath.Join(home, f)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{
		".claude/skills/linked": home + "/dev/linked", ".claude/skills/gone": "/nonexistent", ".claude/skills/loop": home + "/.claude/skills",
		".claude/skills/stolen": home + "/.ssh", ".claude/plugins/cache/m/p/latest": "1.0", ".claude/plugins/cache/m/stolen": home + "/.ssh/key", ".claude/plugins/cache/m/hist": home + "/.claude/history.jsonl",
	} {
		if err := os.Symlink(to, filepath.Join(home, link)); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func listTree(t *testing.T, dir string) string {
	t.Helper()
	out, err := exec.Command("sh", "-c", `cd "$0" && find . -type f -o -type l | sort | while read -r f; do printf '%s %s\n' "$f" "$(cksum < "$f" 2>/dev/null)"; done`, dir).Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// runSetup answers the wizard's questions on a real terminal; \x04 ends the input.
func runSetup(t *testing.T, d deps, answers string, args ...string) (string, error) {
	t.Helper()
	master, slave, err := pty.Open()
	if err != nil {
		t.Skip(err)
	}
	defer master.Close()
	defer slave.Close()
	if _, err := master.WriteString(answers); err != nil {
		t.Fatal(err)
	}
	root := rootWith(d)
	var out bytes.Buffer
	root.SetIn(slave)
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(append([]string{"profile", "setup"}, args...))
	err = root.Execute()
	return out.String(), err
}

func TestProfileSetupCopiesTheWholeSetupAndNothingElse(t *testing.T) {
	home := setupHome(t)
	d, base := testDeps(t)
	cfg, state := base+"/cfg", base+"/state"
	os.MkdirAll(cfg, 0o755)
	os.WriteFile(cfg+"/config", []byte("# mine\negress = \"internet\"\n\n[limits]\n"), 0o600)
	before := listTree(t, home)

	// Claude Code, OpenCode, git, prompts off, default profile, create
	out, err := runSetup(t, d, "\n\n\ny\ny\ny\n", "work")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if after := listTree(t, home); after != before {
		t.Errorf("the user's home changed:\n%s\n---\n%s", before, after)
	}
	dh, lh := profile.DeclaredHome(cfg, "work"), profile.LiveHome(state, "work")
	for _, f := range []string{".claude/CLAUDE.md", ".claude/skills/one/SKILL.md", ".claude/skills/linked/SKILL.md", ".config/opencode/opencode.jsonc", ".config/opencode/skills/two/SKILL.md"} {
		for _, h := range []string{dh, lh} {
			if fi, err := os.Lstat(filepath.Join(h, f)); err != nil || !fi.Mode().IsRegular() {
				t.Errorf("%s is not a file in %s: %v", f, h, err)
			}
		}
	}
	for _, f := range []string{".claude/plugins/installed_plugins.json", ".claude/plugins/known_marketplaces.json", ".claude/plugins/cache/m/p/latest/plugin.json",
		".claude/plugins/cache/m/p/1.0/cacert.pem", ".config/opencode/node_modules/left-pad/index.js", ".config/opencode/provider.json", ".claude.json", ".claude/skills/one/.env", ".claude/skills/one/conf.yaml"} {
		if _, err := os.Stat(filepath.Join(lh, f)); err != nil {
			t.Errorf("the live home lacks %s: %v", f, err)
		}
		if _, err := os.Lstat(filepath.Join(dh, f)); err == nil {
			t.Errorf("%s is in the declared part", f)
		}
	}
	for _, h := range []string{dh, lh} {
		if o, err := exec.Command("grep", "-rlE", "LOGIN|HISTORY|oauthAccount|/secret/project", h).Output(); err == nil {
			t.Errorf("copied what must stay: %s", o)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(lh, ".claude.json")); !strings.Contains(string(b), "docs-mcp") {
		t.Errorf("MCP servers: %s", b)
	}
	for _, want := range []string{"my-hooks", "history.jsonl", "service.json", "~/.gitconfig.local", "skills/gone (dangling link)", "skills/stolen (links to a credential", "skills/one/auth.json (looks like a credential)", "1 MCP servers", "1 MCP servers that you set up for single projects", "m/hist (links to history", "network level: tool"} {
		if !strings.Contains(out, want) {
			t.Errorf("the plan does not say %q:\n%s", want, out)
		}
	}

	var s struct {
		Model       string
		Hooks       map[string]any
		Permissions map[string]any
		Sandbox     map[string]any
	}
	b, _ := os.ReadFile(filepath.Join(lh, ".claude/settings.json"))
	if err := json.Unmarshal(b, &s); err != nil || s.Model != "opus" || s.Hooks["Stop"] == nil || s.Permissions["deny"] == nil ||
		s.Permissions["defaultMode"] != "bypassPermissions" || s.Sandbox["enabled"] != false || s.Sandbox["x"] == nil {
		t.Errorf("settings.json: %v %s", err, b)
	}
	if b, _ := os.ReadFile(filepath.Join(lh, ".config/opencode/opencode.json")); !strings.Contains(string(b), `"permission": "allow"`) {
		t.Errorf("opencode.json: %s", b)
	}
	if to, err := os.Readlink(filepath.Join(dh, ".gitconfig")); err != nil || to != home+"/.gitconfig" {
		t.Errorf("git link: %q %v", to, err)
	}
	if n, err := exec.Command("git", "config", "--file", filepath.Join(lh, ".gitconfig"), "user.name").Output(); err != nil || strings.TrimSpace(string(n)) != "Made Up" {
		t.Errorf("git name in the live home: %q %v", n, err)
	}
	if b, _ := os.ReadFile(profile.ProfileToml(cfg, "work")); !strings.Contains(string(b), `egress_deny = ["mcp-proxy.anthropic.com"]`) || !strings.Contains(string(b), `egress = "tool"`) {
		t.Errorf("profile.toml: %s", b)
	}
	if b, _ := os.ReadFile(cfg + "/config"); string(b) != "profile = \"work\"\n# mine\negress = \"internet\"\n\n[limits]\n" {
		t.Errorf("global config: %q", b)
	}
	if fi, _ := os.Stat(cfg + "/config"); fi.Mode().Perm() != 0o600 {
		t.Errorf("the mode of the global config changed: %v", fi.Mode())
	}
	diff, err := run(t, d, "profile", "diff", "work")
	if err != nil || strings.Contains(diff, "conflict") || strings.Contains(diff, "live-only") || strings.Contains(diff, "create") || strings.Contains(diff, "update") {
		t.Errorf("not in step after the setup: %v\n%s", err, diff)
	}
}

func TestProfileSetupStoppedWritesNothing(t *testing.T) {
	setupHome(t)
	for name, answers := range map[string]string{"at once": "\x04", "halfway": "y\ny\n\x04", "plan refused": "\n\n\ny\ny\nn\n", "plan not answered": "\n\n\ny\ny\n\x04"} {
		d, base := testDeps(t)
		out, err := runSetup(t, d, answers, "work")
		if err == nil || !strings.Contains(err.Error(), "nothing was written") {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
		if got := listTree(t, base); got != "" {
			t.Errorf("%s left files:\n%s", name, got)
		}
	}
	d, base := testDeps(t)
	if _, err := run(t, d, "profile", "setup", "work"); err == nil || !strings.Contains(err.Error(), "needs a terminal") {
		t.Errorf("without a terminal: %v", err)
	}
	if _, err := run(t, d, "profile", "create", "work"); err != nil {
		t.Fatal(err)
	}
	before := listTree(t, base)
	if _, err := runSetup(t, d, "\n\n\n\n\ny\n", "work"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("existing profile: %v", err)
	}
	if listTree(t, base) != before {
		t.Error("an existing profile was changed")
	}
}

// A failure while writing removes what the wizard made: the user can run it again.
func TestProfileSetupCleansUpAfterAFailure(t *testing.T) {
	setupHome(t)
	d, base := testDeps(t)
	os.MkdirAll(base+"/cfg", 0o755)
	os.MkdirAll(base+"/state", 0o500) // the live home cannot be made
	if out, err := runSetup(t, d, "\n\n\nn\nn\ny\n", "work"); err == nil || !strings.Contains(out, "Create it?") {
		t.Fatalf("no error, or not while writing (%v):\n%s", err, out)
	}
	if profile.Exists(base+"/cfg", "work") {
		t.Error("half a profile was left")
	}
}

func TestSetProfileKey(t *testing.T) {
	for in, want := range map[string]string{
		"":                               "profile = \"w\"\n",
		"a = 1\nprofile = \"x\"\n[t]\n":  "a = 1\nprofile = \"w\"\n[t]\n",
		"[t]\nprofile = \"not mine\"\n":  "profile = \"w\"\n[t]\nprofile = \"not mine\"\n",
		"profile_x = 1\n# profile = 2\n": "profile = \"w\"\nprofile_x = 1\n# profile = 2\n",
	} {
		if got := string(setProfileKey([]byte(in), "w")); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
