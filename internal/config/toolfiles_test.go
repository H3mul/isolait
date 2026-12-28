package config

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/H3mul/isolait/internal/trust"
)

// toolHome is a global directory with a config and files in tools/.
func toolHome(t *testing.T, global string, files map[string]string) (Paths, func() Result) {
	t.Helper()
	d := t.TempDir()
	p := Paths{GlobalDir: filepath.Join(d, "g"), StateDir: filepath.Join(d, "s")}
	work := filepath.Join(d, "w")
	for _, x := range []string{p.GlobalDir + "/tools", p.StateDir, work} {
		must(t, os.MkdirAll(x, 0o755))
	}
	must(t, os.WriteFile(filepath.Join(p.GlobalDir, FileName), []byte(global), 0o600))
	for n, s := range files {
		must(t, os.WriteFile(filepath.Join(p.GlobalDir, ToolsDir, n), []byte(s), 0o600))
	}
	return p, func() Result {
		t.Helper()
		res, err := Load(p, work, Layer{}, trust.Open(p.StateDir))
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
}

// request-tools 2.1: shipped, then the file, then the global config, for each key.
func TestToolFilePrecedence(t *testing.T) {
	keys := [][3]string{ // the key, in the file, in the global config
		{"secret_env", `{A = "f"}`, `{A = "g"}`}, {"files", `["~/f"]`, `["~/g"]`}, {"ssh_agent", "true", "false"},
		{"egress_providers", `["github"]`, `["openai"]`}, {"egress_allow", `["f.example"]`, `["g.example"]`}, {"refuse", `["f"]`, `["g"]`},
		{"idle", `"1m"`, `"2m"`}, {"max", `"1h"`, `"2h"`}, {"answer", `"10s"`, `"20s"`},
	}
	if n := len((SecretToolLayer{SecretEnv: map[string]string{}, Files: []string{}, SSHAgent: new(bool), EgressProviders: []string{}, EgressAllow: []string{}, Refuse: []string{}, Idle: new(string), Max: new(string), Answer: new(string)}).keys()); n != len(keys) {
		t.Fatalf("%d keys", n)
	}
	for _, k := range keys {
		file, global := k[0]+" = "+k[1], k[0]+" = "+k[2]
		for _, name := range []string{"gh", "acli"} {
			table := "[secret_tool." + name + "]\n"
			_, load := toolHome(t, "", map[string]string{name: table + file})
			if res := load(); !slices.Contains(res.ToolLines(name), strings.ReplaceAll(file, `"`, `'`)) || len(res.Warnings) > 0 {
				t.Errorf("%s: the file does not win over the shipped value: %q %q", k[0], res.ToolLines(name), res.Warnings)
			}
			_, load = toolHome(t, table+global, map[string]string{name: table + file})
			if res := load(); !slices.Contains(res.ToolLines(name), strings.ReplaceAll(global, `"`, `'`)) {
				t.Errorf("%s: the global config does not win over the file: %q", k[0], res.ToolLines(name))
			}
		}
	}
}

func TestBrokenToolFilesAreLeftOut(t *testing.T) {
	good := "[secret_tool.good]\nfiles = [\"~/x\"]"
	p, load := toolHome(t, `tool_access = { gone = "ask", good = "ask" }`, map[string]string{
		"good": good, "other": good, "two": "[secret_tool.two]\n" + good, "key": "egress = \"lan\"\n[secret_tool.key]\n", "broken": "[", "provider": "[secret_tool.provider]\negress_providers = [\"nope\"]"})
	must(t, os.Symlink(filepath.Join(p.GlobalDir, ToolsDir, "good"), filepath.Join(p.GlobalDir, ToolsDir, "link")))
	res := load()
	tools, access, _, err := res.SecretTools()
	if err != nil || len(access) != 1 || access["good"] != ToolAsk || len(tools) != len(shippedTools)+1 {
		t.Errorf("%v %v %v", tools, access, err)
	}
	all := strings.Join(res.Warnings, "\n")
	for _, n := range []string{"other", "two", "key", "broken", "provider", "link", "gone"} {
		if !strings.Contains(all, filepath.Join(ToolsDir, n)) {
			t.Errorf("no warning names %s: %s", n, all)
		}
	}
	if len(res.Warnings) != 7 {
		t.Errorf("%d warnings: %s", len(res.Warnings), all)
	}
}

// Neither the shipped values nor the global config take the place of a file that cannot be used.
func TestABrokenFileLeavesAShippedToolOut(t *testing.T) {
	for _, file := range []string{"[", "[secret_tool.gh]\negress_providers = [\"gihub\"]\negress_allow = []"} {
		p, load := toolHome(t, "tool_access = { gh = \"ask\" }\n[secret_tool.gh]\nidle = \"1m\"", map[string]string{"gh": file})
		res := load()
		tools, access, _, err := res.SecretTools()
		if _, ok := tools["gh"]; ok || err != nil || len(access) != 0 || len(tools) != len(shippedTools)-1 || len(res.Warnings) != 1 {
			t.Errorf("%q: %v %v %v %q", file, tools["gh"], access, err, res.Warnings)
		}
		if _, err := res.DraftTool("gh", []string{`max = "1h"`}); err == nil {
			t.Error("a broken file would be written over")
		}
		if b, _ := os.ReadFile(filepath.Join(p.GlobalDir, ToolsDir, "gh")); string(b) != file {
			t.Error("the file changed")
		}
	}
}

// request-tools 2.2, 2.4 and 4.2: what is shown is what is written.
func TestDraftTool(t *testing.T) {
	p, load := toolHome(t, "[secret_tool.mine]\nrefuse = [\"x\"]\n", nil)
	d, err := load().DraftTool("kubectl", []string{`egress_allow = ["10.0.0.5"]`})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(d.Diff, []string{`+ egress_allow = ['10.0.0.5']`}) || !slices.Contains(d.Tool.Refuse, "--kubeconfig") || d.Tool.Deep || len(d.Tool.Files) != 1 {
		t.Errorf("one key of a shipped tool: %+v", d)
	}
	if ents, _ := os.ReadDir(filepath.Join(p.GlobalDir, ToolsDir)); len(ents) != 0 {
		t.Error("a draft wrote something")
	}
	must(t, d.Write())
	if fi, err := os.Stat(d.File); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", fi, err)
	}
	if got := load().ToolLines("kubectl"); !slices.Contains(got, d.Diff[0][2:]) || len(got) != 3 {
		t.Errorf("read back: %q", got)
	}
	if err := d.Write(); !errors.Is(err, ErrToolChanged) {
		t.Errorf("the file changed since the draft: %v", err)
	}
	d, err = load().DraftTool("kubectl", []string{`egress_allow = ["10.0.0.6"]`, `refuse = ["x"]`})
	if err != nil || !d.Tool.Deep || !slices.Contains(d.Diff, `- egress_allow = ['10.0.0.5']`) || !slices.Contains(d.Diff, `+ egress_allow = ['10.0.0.6']`) {
		t.Errorf("a change: %q %v", d.Diff, err)
	}
	if d, err = load().DraftTool("kubectl", []string{`egress_allow = ["10.0.0.5"]`}); err != nil || len(d.Diff) != 0 {
		t.Errorf("no change: %q %v", d.Diff, err)
	}
	for set, want := range map[string]string{
		`refuse = ["y"]`:                   "[secret_tool.mine]",
		"files = [\"~/a\"]\nidle = \"1m\"": "one line",
		"files = [\"~/a\u202e\"]":          "one line",
		`nope = 1`:                         "unknown key",
		`files = "~/a"`:                    "files",
		`files = ["/etc/passwd"]`:          "below your home",
		`egress_providers = ["nope"]`:      "nope",
		`egress_allow = ["*.github.io"]`:   "github.io",
		`# nothing`:                        "KEY = VALUE",
		`secret_tool.gh.files = ["~/a"]`:   "unknown key",
	} {
		if _, err := load().DraftTool("mine", []string{set}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", set, err, want)
		}
	}
	if _, err := load().DraftTool("a/b", []string{`idle = "1m"`}); err == nil {
		t.Error("a name with a slash")
	}
	d, err = load().DraftTool("a.b", []string{`secret_env = { T = "pass show 'x y'" }`, `ssh_agent = true`})
	if err != nil {
		t.Fatal(err)
	}
	must(t, d.Write())
	if tools, _, _, _ := load().SecretTools(); tools["a.b"].SecretEnv["T"] != "pass show 'x y'" || !tools["a.b"].SSHAgent {
		t.Errorf("a name with a dot: %+v", tools["a.b"])
	}
}

func TestTwoWritersOfATool(t *testing.T) {
	_, load := toolHome(t, "", nil)
	var wg sync.WaitGroup
	won := make(chan error, 8)
	var ds []ToolDraft
	for i := range 8 {
		d, err := load().DraftTool("x", []string{`files = ["~/f` + string(rune('a'+i)) + `"]`})
		must(t, err)
		ds = append(ds, d)
	}
	for _, d := range ds {
		wg.Go(func() { won <- d.Write() })
	}
	wg.Wait()
	close(won)
	n := 0
	for err := range won {
		if err == nil {
			n++
		} else if !errors.Is(err, ErrToolChanged) {
			t.Error(err)
		}
	}
	if n != 1 {
		t.Errorf("%d of 8 drafts of the same state were written", n)
	}
}
