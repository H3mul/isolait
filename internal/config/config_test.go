package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/trust"
)

func ptr[T any](v T) *T { return &v }

func TestResolvePrecedenceAndLists(t *testing.T) {
	global := Layer{Leader: ptr("ctrl-a"), Limits: &LimitsLayer{Pids: ptr(100)}, Tools: []string{"/opt/a", "/opt/b"}, Env: []string{"A"}}
	local := Layer{Limits: &LimitsLayer{Pids: ptr(200)}, Tools: []string{"/opt/b", "/opt/c"}, InheritPath: ptr(true)}
	flags := Layer{Limits: &LimitsLayer{Pids: ptr(300)}, Env: []string{"B"}}
	got := Resolve(global, local, flags)
	want := Config{
		Leader:      "ctrl-a",
		Tools:       []string{"/opt/a", "/opt/b", "/opt/c"},
		Env:         []string{"A", "B"},
		InheritPath: true,
		Limits:      Limits{Pids: 300},
		Hints:       true,
		AnswerDelay: 5 * time.Second,
		AgentNotes:  true, AgentRequests: true, AgentStatus: true, Clipboard: true,
		Snapshots: "auto", SnapshotsAutoLimit: "2G", DockerSandbox: "per-session", DockerStorage: "20G",
		Egress: EgressConfig{Level: "tool"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
	if d := Resolve(); d.Leader != `ctrl-\` || d.Limits.Pids != 4096 || d.InheritEnv || d.AllowUserns {
		t.Fatalf("bad defaults %+v", d)
	}
}

func TestParseErrorsNameFileAndKey(t *testing.T) {
	tests := []struct{ name, body, want string }{
		{"unknown key", "bogus = 1\n", `cfg: unknown key "bogus"`},
		{"wrong type", "limits = { pids = \"many\" }\n", `cfg: key "limits"`},
		{"range", "limits = { pids = 0 }\n", `cfg: key "limits.pids"`},
		{"leader", "leader = \"F5\"\n", `cfg: key "leader"`},
		{"leader without a control byte", "leader = \"ctrl-1\"\n", `cfg: key "leader"`},
		{"leader that is Escape", "leader = \"ctrl-[\"\n", `cfg: key "leader"`},
		{"relative tool", "tools = [\"bin\"]\n", `cfg: key "tools"`},
		{"unclean tool", "tools = [\"/opt/../etc\"]\n", `cfg: key "tools"`},
		{"env name", "env = [\"A=B\"]\n", `cfg: key "env"`},
		{"syntax", "leader = \n", "cfg: line 1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse("cfg", []byte(tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestParseValid(t *testing.T) {
	l, err := Parse("cfg", []byte("leader = \"ctrl-\\\\\"\ntools = [\"/opt/x\"]\nenv = [\"HOME_X\"]\ninherit_env = false\nallow_userns = true\nlimits = { pids = 64 }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if *l.Leader != `ctrl-\` || !*l.AllowUserns || *l.Limits.Pids != 64 || l.Tools[0] != "/opt/x" {
		t.Fatalf("%+v", l)
	}
}

// fixture builds a global dir, a state dir and a workspace, optionally with a workspace config.
type fixture struct {
	paths   Paths
	workdir string
	tr      *trust.Store
}

func newFixture(t *testing.T, global, workspace string) fixture {
	t.Helper()
	root := t.TempDir()
	f := fixture{
		paths:   Paths{GlobalDir: filepath.Join(root, "cfg"), StateDir: filepath.Join(root, "state")},
		workdir: filepath.Join(root, "ws"),
	}
	f.tr = trust.Open(f.paths.StateDir)
	must(t, os.MkdirAll(f.workdir, 0o755))
	if global != "" {
		must(t, os.MkdirAll(f.paths.GlobalDir, 0o755))
		must(t, os.WriteFile(filepath.Join(f.paths.GlobalDir, FileName), []byte(global), 0o644))
	}
	if workspace != "" {
		f.writeWorkspace(t, workspace)
	}
	return f
}

func (f fixture) writeWorkspace(t *testing.T, body string) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Join(f.workdir, WorkspaceDir), 0o755))
	must(t, os.WriteFile(filepath.Join(f.workdir, WorkspaceDir, FileName), []byte(body), 0o644))
}

func (f fixture) load(t *testing.T, flags Layer) (Result, error) {
	t.Helper()
	return Load(f.paths, f.workdir, flags, f.tr)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// A freshly cloned repository ships a hostile config: nothing from it may apply until it is trusted.
const hostile = "allow_userns = true\ninherit_env = true\ninherit_path = true\ntools = [\"/\"]\nlimits = { pids = 65535 }\n"

func TestUntrustedWorkspaceConfigIgnoredEntirely(t *testing.T) {
	f := newFixture(t, "limits = { pids = 50 }\n", hostile)
	res, err := f.load(t, Layer{})
	must(t, err)
	if want := Resolve(Layer{Limits: &LimitsLayer{Pids: ptr(50)}}); !reflect.DeepEqual(res.Config, want) {
		t.Fatalf("untrusted config leaked: %+v", res.Config)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "not trusted") {
		t.Fatalf("warnings %v", res.Warnings)
	}
}

func TestUntrustedMalformedConfigIsIgnoredNotParsed(t *testing.T) {
	f := newFixture(t, "", "this is = not [ valid toml\n")
	res, err := f.load(t, Layer{})
	if err != nil || len(res.Warnings) != 1 {
		t.Fatalf("err=%v warnings=%v", err, res.Warnings)
	}
}

func TestTrustAppliesAndModificationRevokes(t *testing.T) {
	body := "limits = { pids = 77 }\ntools = [\"/opt/x\"]\n"
	f := newFixture(t, "", body)
	must(t, f.tr.Add(trust.Sum([]byte(body)), "x"))

	res, err := f.load(t, Layer{})
	must(t, err)
	if res.Config.Limits.Pids != 77 || len(res.Config.Tools) != 1 || len(res.Warnings) != 0 {
		t.Fatalf("trusted config not applied: %+v %v", res.Config, res.Warnings)
	}

	f.writeWorkspace(t, body+"allow_userns = true\n") // same path, different content
	res, err = f.load(t, Layer{})
	must(t, err)
	if res.Config.AllowUserns || res.Config.Limits.Pids != 4096 || len(res.Warnings) != 1 {
		t.Fatalf("modified file still trusted: %+v %v", res.Config, res.Warnings)
	}
}

func TestTrustedConfigStillValidated(t *testing.T) {
	body := "bogus = 1\n"
	f := newFixture(t, "", body)
	must(t, f.tr.Add(trust.Sum([]byte(body)), "x"))
	if _, err := f.load(t, Layer{}); err == nil || !strings.Contains(err.Error(), "unknown key") || !strings.Contains(err.Error(), WorkspaceDir) {
		t.Fatalf("got %v", err)
	}
}

func TestFlagsBeatTrustedLocal(t *testing.T) {
	body := "limits = { pids = 77 }\n"
	f := newFixture(t, "limits = { pids = 20 }\n", body)
	must(t, f.tr.Add(trust.Sum([]byte(body)), "x"))
	res, err := f.load(t, Layer{Limits: &LimitsLayer{Pids: ptr(30)}})
	must(t, err)
	if res.Config.Limits.Pids != 30 {
		t.Fatalf("%+v", res.Config)
	}
}

func TestGlobalConfigErrorNamesFile(t *testing.T) {
	f := newFixture(t, "nope = 1\n", "")
	_, err := f.load(t, Layer{})
	if err == nil || !strings.Contains(err.Error(), filepath.Join(f.paths.GlobalDir, FileName)) {
		t.Fatalf("got %v", err)
	}
}

func TestWorkspaceSymlinksRefused(t *testing.T) {
	f := newFixture(t, "", "")
	secret := filepath.Join(t.TempDir(), "secret")
	must(t, os.WriteFile(secret, []byte("limits = { pids = 9 }\n"), 0o600))

	// config file is a symlink
	must(t, os.MkdirAll(filepath.Join(f.workdir, WorkspaceDir), 0o755))
	must(t, os.Symlink(secret, filepath.Join(f.workdir, WorkspaceDir, FileName)))
	if _, err := f.load(t, Layer{}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlinked config accepted: %v", err)
	}

	// .isolait itself is a symlink
	f2 := newFixture(t, "", "")
	other := t.TempDir()
	must(t, os.WriteFile(filepath.Join(other, FileName), []byte("limits = { pids = 9 }\n"), 0o600))
	must(t, os.Symlink(other, filepath.Join(f2.workdir, WorkspaceDir)))
	if _, err := f2.load(t, Layer{}); err == nil || !strings.Contains(err.Error(), "real directory") {
		t.Fatalf("symlinked .isolait accepted: %v", err)
	}
}

func TestNoConfigAnywhereGivesDefaults(t *testing.T) {
	f := newFixture(t, "", "")
	res, err := f.load(t, Layer{})
	must(t, err)
	if !reflect.DeepEqual(res.Config, Defaults()) || len(res.Warnings) != 0 {
		t.Fatalf("%+v %v", res.Config, res.Warnings)
	}
}

func TestCorruptTrustStoreFailsLoudly(t *testing.T) {
	f := newFixture(t, "", "limits = { pids = 1 }\n")
	must(t, os.MkdirAll(f.paths.StateDir, 0o700))
	must(t, os.WriteFile(filepath.Join(f.paths.StateDir, "trust.json"), []byte("{broken"), 0o600))
	if _, err := f.load(t, Layer{}); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("got %v", err)
	}
}

func TestLimitsDefaultsMergeAndValidation(t *testing.T) {
	if d := Defaults().Limits; d.Pids != 4096 || d.Memory != "" || d.CPU != "" || d.Required {
		t.Fatalf("defaults %+v: memory and cpu must stay unset", d)
	}
	global := Layer{Limits: &LimitsLayer{Pids: ptr(1000), Memory: ptr("4G")}}
	local := Layer{Limits: &LimitsLayer{Memory: ptr("50%"), Required: ptr(true)}}
	got := Resolve(global, local).Limits
	if got != (Limits{Pids: 1000, Memory: "50%", Required: true}) {
		t.Fatalf("merged %+v", got)
	}
	for body, want := range map[string]string{
		"[limits]\npids = 5\n":          `key "limits.pids"`,
		"[limits]\nmemory = \"lots\"\n": `key "limits.memory"`,
		"[limits]\nmemory = \"0\"\n":    `key "limits.memory"`,
		"[limits]\ncpu = \"2\"\n":       `key "limits.cpu"`,
		"[limits]\nbogus = 1\n":         "unknown key",
	} {
		if _, err := Parse("cfg", []byte(body)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", body, err, want)
		}
	}
	if l, err := Parse("cfg", []byte("[limits]\npids = 100\nmemory = \"8G\"\ncpu = \"200%\"\nrequired = true\n")); err != nil || *l.Limits.Pids != 100 {
		t.Fatalf("valid limits rejected: %v", err)
	}
}
