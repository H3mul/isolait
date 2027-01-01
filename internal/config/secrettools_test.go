package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/trust"
)

func loadTools(t *testing.T, global, workspace, policy string) (Result, error) {
	t.Helper()
	base := t.TempDir()
	p, wd := Paths{GlobalDir: base + "/cfg", StateDir: base + "/state"}, base+"/proj"
	os.MkdirAll(p.GlobalDir, 0o755)
	os.MkdirAll(wd+"/.isolait", 0o755)
	tr := trust.Open(p.StateDir)
	os.WriteFile(p.GlobalDir+"/config", []byte(global), 0o600)
	if workspace != "" {
		os.WriteFile(wd+"/.isolait/config", []byte(workspace), 0o600)
		if err := tr.Add(trust.Sum([]byte(workspace)), wd+"/.isolait/config"); err != nil {
			t.Fatal(err)
		}
	}
	if policy != "" {
		f, real, err := PolicyPath(p.GlobalDir, wd)
		if err != nil {
			t.Fatal(err)
		}
		os.MkdirAll(filepath.Dir(f), 0o755)
		os.WriteFile(f, []byte("path = \""+real+"\"\n"+policy), 0o600)
	}
	return Load(p, wd, Layer{}, tr)
}

// The proposal's examples.
const toolsExample = `
tool_access = { gh = "no-ask", kubectl = "off" }

[tool_rules]
default = "ask"
idle = "10m"

[secret_tool.kubectl]
idle = "5m"
egress_allow = ["cluster.example"]

[secret_tool.mytool]
secret_env = { MY_TOKEN = "pass show mytool" }
egress_providers = ["github"]
refuse = ["login", "--config"]
`

func TestSecretToolsFromConfig(t *testing.T) {
	res, err := loadTools(t, toolsExample, `tool_access = { gh = "off", ssh = "off" }`+"\n"+`tools = ["/opt/x"]`, `tool_access = { ssh = "ask" }`)
	if err != nil {
		t.Fatal(err)
	}
	tools, access, def, err := res.SecretTools()
	if err != nil {
		t.Fatal(err)
	}
	if def != ToolAsk || access["gh"] != ToolOff || access["ssh"] != ToolAsk || access["kubectl"] != ToolOff {
		t.Errorf("order of global, workspace, policy: %v (default %s)", access, def)
	}
	k := tools["kubectl"]
	if k.Idle != 5*time.Minute || k.Max != 0 || k.Answer != time.Minute || !slices.Contains(k.Refuse, "--kubeconfig") || !slices.Equal(k.Allow, []string{"cluster.example"}) || !slices.Equal(k.Files, []string{".kube/config"}) {
		t.Errorf("a change to a shipped tool: %+v", k)
	}
	if m := tools["mytool"]; m.Idle != 10*time.Minute || !slices.Contains(m.Hosts, "api.github.com") || m.SecretEnv["MY_TOKEN"] != "pass show mytool" {
		t.Errorf("a new tool: %+v", m)
	}
	if !tools["ssh"].SSHAgent || tools["gh"].SSHAgent {
		t.Error("only ssh gets the SSH agent")
	}
	if len(res.Config.Tools) != 1 {
		t.Errorf("the key tools changed its meaning: %v", res.Config.Tools)
	}
}

func TestAnUnknownToolCanBeTurnedOff(t *testing.T) {
	for _, how := range []string{"off", "ask"} {
		r := Result{tiers: []tier{{"x", "x", Layer{ToolAccess: map[string]string{"nope": how}}}}}
		var err error
		if r.catalog, err = catalogOf(nil, ""); err != nil {
			t.Fatal(err)
		}
		if _, access, _, err := r.SecretTools(); err != nil || len(access) != 0 || r.ToolOff("nope") != (how == "off") {
			t.Errorf("%s: %v %v", how, access, err)
		}
	}
}

func TestCommittedConfigCannotAllowOrDefineATool(t *testing.T) {
	for _, ws := range []string{"[secret_tool.x]\nfiles = [\"~/x\"]", "[tool_rules]\ndefault = \"no-ask\"", `tool_access = { gh = "ask" }`, `tool_access = { gh = "direct" }`, `tool_access = { gh = "no-ask" }`} {
		if _, err := loadTools(t, "", ws, ""); err == nil {
			t.Errorf("accepted from a committed config: %s", ws)
		}
	}
	for _, pol := range []string{"[secret_tool.x]\nfiles = [\"~/x\"]", "[tool_rules]\nidle = \"1m\""} {
		if _, err := loadTools(t, "", "", pol); err == nil || !strings.Contains(err.Error(), "global config") {
			t.Errorf("a definition outside the global config: %v", err)
		}
	}
}

func TestSecretToolMistakesAreNamed(t *testing.T) {
	for in, want := range map[string]string{
		"[secret_tool.\"a/b\"]\n":                                   "command name",
		"[secret_tool.isolait]\n":                                   "command name",
		"[secret_tool.x]\nfiles = [\"/etc/shadow\"]":                "below your home",
		"[secret_tool.x]\nfiles = [\"~/../y\"]":                     "below your home",
		"[secret_tool.x]\nsecret_env = { \"A B\" = \"c\" }":         "variable name",
		"[secret_tool.x]\nsecret_env = { A = \" \" }":               "variable name",
		"[secret_tool.request]\n":                                   "command name",
		"[secret_tool.x]\nanswer = \"5s\"":                          "more than 5s",
		"answer_delay = \"0s\"":                                     `from "1s" to "30s"`,
		"answer_delay = \"31s\"":                                    `from "1s" to "30s"`,
		"answer_delay = \"soon\"":                                   `from "1s" to "30s"`,
		"answer_delay = \"10s\"\n[tool_rules]\nanswer = \"10s\"":    "more than 10s",
		"[secret_tool.x]\nidle = \"soon\"":                          "15m",
		"[secret_tool.x]\nrefuse = [\"a b\"]":                       "one word",
		"[tool_rules]\ndefault = \"off\"":                           "tool_rules.default",
		"tool_access = { gh = \"yes\" }":                            "no-ask",
		"[secret_tool.x]\nsecret = 1":                               "unknown key",
		"[secret_tool.docker]\nfiles = [\"~/.docker/config.json\"]": "takes no login",
		"[secret_tool.docker]\nsecret_env = { A = \"b\" }":          "takes no login",
		"[secret_tool.docker]\nssh_agent = true":                    "takes no login",
		"tool_access = { docker = \"direct\" }":                     "cannot be direct",
		"docker_sandbox = \"shared\"":                               "per-session",
		"docker_sandbox = true":                                     "docker_sandbox",
		"docker_storage = \"10M\"":                                  "1G",
	} {
		if _, err := loadTools(t, in, "", ""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", in, err, want)
		}
	}
	res, err := loadTools(t, `tool_access = { nope = "ask" }`, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, access, _, err := res.SecretTools(); err != nil || len(access) != 0 || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "nope") {
		t.Errorf("access to a tool that does not exist: %v, %v, %q", access, err, res.Warnings)
	}
}

// docker-tool 2.3 and 2.6: only docker has an engine, and only the user's two files say which.
func TestDockerSandbox(t *testing.T) {
	engine := func(global, workspace, policy string) SecretTool {
		t.Helper()
		res, err := loadTools(t, global, workspace, policy)
		if err != nil {
			t.Fatal(err)
		}
		tools, _, _, err := res.SecretTools()
		if err != nil {
			t.Fatal(err)
		}
		for name, d := range tools {
			if (d.Engine != "") != (name == "docker") || (d.Storage != 0) != (name == "docker") {
				t.Errorf("%s has the engine %q and may store %d", name, d.Engine, d.Storage)
			}
		}
		return tools["docker"]
	}
	if d := engine("[secret_tool.mine]\nrefuse = [\"x\"]\n", "", ""); d.Engine != DockerPerSession || d.Storage != 20<<30 || len(d.Hosts) == 0 || len(d.Files)+len(d.SecretEnv) != 0 {
		t.Errorf("default: %+v", d)
	}
	if d := engine("docker_sandbox = \"off\"\ndocker_storage = \"5G\"\n", "", ""); d.Engine != DockerOff || d.Storage != 5<<30 {
		t.Errorf("the global config: %+v", d)
	}
	if d := engine("", "", "docker_sandbox = \"off\"\n"); d.Engine != DockerOff {
		t.Errorf("the policy of the project: %+v", d)
	}
	if _, err := loadTools(t, "", "docker_sandbox = \"off\"\n", ""); err == nil || !strings.Contains(err.Error(), "docker_sandbox") {
		t.Errorf("a repository turned the isolation off: %v", err)
	}
	res, err := loadTools(t, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`docker_sandbox = "off"`, `engine = "off"`, `Engine = "off"`, `files = ["~/.docker/config.json"]`, `ssh_agent = true`, `secret_env = { A = "b" }`} {
		if d, err := res.DraftTool("docker", []string{s}); err == nil {
			t.Errorf("a request may say %s: %+v", s, d.Tool)
		}
	}
	d, err := res.DraftTool("docker", []string{`egress_allow = ["registry.example"]`})
	if err != nil || d.Tool.Engine != DockerPerSession || !slices.Contains(d.Tool.Allow, "registry.example") {
		t.Errorf("a request for another host: %+v %v", d.Tool, err)
	}
}
