package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/trust"
)

// writePolicy writes the policy file of workdir; body may use %q once for its real path.
func (f fixture) writePolicy(t *testing.T, workdir, body string) string {
	t.Helper()
	file, real, err := PolicyPath(f.paths.GlobalDir, workdir)
	must(t, err)
	must(t, os.MkdirAll(filepath.Dir(file), 0o755))
	if strings.Contains(body, "%q") {
		body = fmt.Sprintf(body, real)
	}
	must(t, os.WriteFile(file, []byte(body), 0o644))
	return file
}

func (f fixture) trusted(t *testing.T, body string) {
	t.Helper()
	f.writeWorkspace(t, body)
	must(t, f.tr.Add(trust.Sum([]byte(body)), "x"))
}

// workspace-policy 1.1: flags, then the policy file, then the committed config, then the rest; lists extend.
func TestPolicyFilePrecedence(t *testing.T) {
	f := newFixture(t, "egress_deny = [\"global.example\"]\n", "")
	f.trusted(t, "egress = \"internet\"\negress_allow = [\"committed.example\"]\negress_deny = [\"committed-deny.example\"]\n")
	file := f.writePolicy(t, f.workdir, "path = %q\negress = \"tool\"\negress_allow = [\"192.168.1.50\"]\ninherit_env = true\n[egress_tool_providers]\naider = [\"openai\"]\n")
	res, err := f.load(t, Layer{})
	must(t, err)
	eg := res.Config.Egress
	if eg.Level != "tool" || !res.Config.InheritEnv || res.PolicyFile != file ||
		!slices.Equal(eg.Allow, []string{"committed.example", "192.168.1.50"}) || !slices.Equal(eg.Deny, []string{"global.example", "committed-deny.example"}) {
		t.Errorf("%+v, policy file %q", res.Config, res.PolicyFile)
	}
	if out, _, err := res.Egress("aider", os.LookupEnv); err != nil || out.LevelFrom != "workspace policy" || !slices.ContainsFunc(out.Providers, func(p ProviderUse) bool { return p.Name == "openai" && p.From[0] == "command aider, workspace policy" }) {
		t.Errorf("the tool mapping or the level's source: %+v %v", out, err)
	}
	res, err = f.load(t, Layer{Egress: ptr("safe")})
	must(t, err)
	if res.Config.Egress.Level != "safe" {
		t.Errorf("a flag does not beat the policy file: %s", res.Config.Egress.Level)
	}
	f.writePolicy(t, f.workdir, "path = %q\negress_allow = [\"*.github.io\"]\n")
	if _, err := f.load(t, Layer{}); err == nil || !strings.Contains(err.Error(), file) || !strings.Contains(err.Error(), "github.io") {
		t.Errorf("the wildcard check does not name the policy file: %v", err)
	}
}

// 1.1: the file is found by the exact real path of the directory the session starts in.
func TestPolicyFileMatching(t *testing.T) {
	f := newFixture(t, "", "")
	file := f.writePolicy(t, f.workdir, "path = %q\negress = \"lan\"\n")
	at := func(dir string) (Result, error) { return Load(f.paths, dir, Layer{}, f.tr) }

	sub := filepath.Join(f.workdir, "sub")
	other := filepath.Join(filepath.Dir(f.workdir), "other")
	link := filepath.Join(filepath.Dir(f.workdir), "link")
	must(t, os.Mkdir(sub, 0o755))
	must(t, os.Mkdir(other, 0o755))
	must(t, os.Symlink(f.workdir, link))
	for _, dir := range []string{sub, other} {
		if res, err := at(dir); err != nil || res.PolicyFile != "" || res.Config.Egress.Level != "tool" {
			t.Errorf("%s: the policy of %s applies: %+v %v", dir, f.workdir, res.Config.Egress, err)
		}
	}
	if res, err := at(link); err != nil || res.PolicyFile != file || res.Config.Egress.Level != "lan" {
		t.Errorf("through a symlink: %+v %v", res, err)
	}

	for body, want := range map[string]string{
		"egress = \"lan\"\n":      "path",
		"path = \"/elsewhere\"\n": "/elsewhere",
		"path = %q\nbogus = 1\n":  `unknown key "bogus"`,
		"path = 3\n":              "path",
	} {
		f.writePolicy(t, f.workdir, body)
		if _, err := at(f.workdir); err == nil || !strings.Contains(err.Error(), file) || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", body, err)
		}
	}
	f.writePolicy(t, f.workdir, "path = \"/elsewhere\"\n")
	if _, err := at(f.workdir); err == nil || !strings.Contains(err.Error(), f.workdir) {
		t.Errorf("the error does not name both paths: %v", err)
	}

	must(t, os.Rename(file, file+".real"))
	must(t, os.Symlink(file+".real", file))
	if _, err := at(f.workdir); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("a symlinked policy file: %v", err)
	}
	must(t, os.Remove(file))
	must(t, os.Mkdir(file, 0o755))
	if _, err := at(f.workdir); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Errorf("a policy file that is a directory: %v", err)
	}
}

// 1.2: every key against the policy file and the committed config (design decision 6).
func TestKeyPlacement(t *testing.T) {
	const both, policyOnly, neither = "both", "policy", "neither"
	keys := map[string][2]string{ // key: a valid value, and which of the two files accept it
		"env":                       {`["A"]`, both},
		"tools":                     {`["/opt/x"]`, both},
		"limits":                    {`{ pids = 100, memory = "1G", cpu = "50%", required = true }`, both},
		"egress":                    {`"internet"`, both},
		"egress_allow":              {`["a.example"]`, both},
		"egress_deny":               {`["10.0.0.0/8"]`, both},
		"egress_providers":          {`["anthropic"]`, both},
		"profile":                   {`"work"`, both},
		"inherit_path":              {`true`, policyOnly},
		"guard_files":               {`["scripts/run.sh"]`, both},
		"guard_open":                {`[".git/hooks"]`, policyOnly},
		"snapshots":                 {`"on"`, policyOnly},
		"agent_requests":            {`false`, both}, // true: below
		"clipboard":                 {`false`, both}, // true: below
		"agent_status":              {`false`, both}, // true: below
		"agent_notes":               {`false`, policyOnly},
		"snapshots_auto_limit":      {`"1G"`, neither},
		"answer_delay":              {`"2s"`, neither},
		"egress_tool_providers":     {`{ aider = ["openai"] }`, policyOnly},
		"allow_userns":              {`true`, policyOnly},
		"docker_sandbox":            {`"off"`, policyOnly},
		"docker_storage":            {`"5G"`, policyOnly},
		"inherit_env":               {`true`, policyOnly},
		"leader":                    {`"ctrl-a"`, neither},
		"hints":                     {`false`, neither},
		"allow_sensitive_link":      {`["/x"]`, neither},
		"egress_allow_wildcards_ok": {`["*.github.io"]`, neither},
		"egress_provider":           {`{ corp = { description = "x", hosts = ["a.example"] } }`, neither},
		"link":                      {`[{ src = "/x", dst = "x" }]`, neither},
		"merge":                     {`[{ path = "x", keys = ["k"] }]`, neither},
		"tool_access":               {`{ gh = "off" }`, both}, // any other value: TestCommittedConfigCannotAllowOrDefineATool
		"ports":                     {`[3000, "4000-4010"]`, policyOnly},
		"mounts":                    {`[{ path = "/home/x/lib", ro = true }]`, policyOnly},
		"tool_rules":                {`{ default = "no-ask" }`, neither},
		"secret_tool":               {`{ x = { refuse = ["a"] } }`, neither},
		"extends":                   {`"default"`, neither},
	}
	for _, k := range tomlKeys(reflect.TypeOf(Layer{}), "") {
		if top, _, _ := strings.Cut(k, "."); keys[top][0] == "" {
			t.Errorf("key %s has no row here: decide where it is accepted", top)
		}
	}
	check := func(key, body, where string) {
		t.Helper()
		_, perr := ParsePolicy("policy", "/ws", []byte("path = \"/ws\"\n"+body))
		_, cerr := ParseWorkspace("committed", []byte(body))
		if (perr == nil) != (where != neither) || (perr != nil && !strings.Contains(perr.Error(), `"`+key+`"`)) {
			t.Errorf("policy file, %s: %v", body, perr)
		}
		if (cerr == nil) != (where == both) || (cerr != nil && !strings.Contains(cerr.Error(), `"`+key+`"`)) {
			t.Errorf("committed config, %s: %v", body, cerr)
		}
		if where == policyOnly && !strings.Contains(fmt.Sprint(cerr), "isolait workspace edit") {
			t.Errorf("%s: the refusal does not name `isolait workspace edit`: %v", key, cerr)
		}
	}
	for k, v := range keys {
		check(k, k+" = "+v[0]+"\n", v[1])
	}
	check("agent_requests", "agent_requests = true\n", policyOnly)
	check("clipboard", "clipboard = true\n", policyOnly)
	check("agent_status", "agent_status = true\n", policyOnly)
	check("egress", "egress = \"lan\"\n", policyOnly)
	check("egress_allow", "egress_allow = [\"192.168.1.50\"]\n", policyOnly)
	if _, err := ParseWorkspace("committed", []byte("path = \"/ws\"\n")); err == nil {
		t.Error("a committed config accepts path")
	}
}

func TestSnapshotKeys(t *testing.T) {
	for in, want := range map[string]uint64{"2G": 2 << 30, "1K": 1024, "500M": 500 << 20, "1T": 1 << 40, "7": 7} {
		if got := Bytes(in); got != want {
			t.Errorf("%s = %d, want %d", in, got, want)
		}
	}
	for _, bad := range []string{`snapshots = "yes"`, `snapshots_auto_limit = "2 GB"`, `snapshots_auto_limit = "0"`, `snapshots_auto_limit = "50%"`} {
		if _, err := Parse("global", []byte(bad)); err == nil {
			t.Errorf("%s is accepted", bad)
		}
	}
	if c := Resolve(Layer{Snapshots: ptr("off")}, Layer{Snapshots: ptr("on")}); c.Snapshots != "on" || c.SnapshotsAutoLimit != "2G" {
		t.Errorf("%+v", c)
	}
}

// 1.3: --profile, then the policy file, then the committed config, then the global config.
func TestPolicyFileSelectsTheProfile(t *testing.T) {
	f := newFixture(t, "profile = \"personal\"\n", "")
	for _, n := range []string{"personal", "work", "client", "scratch"} {
		makeProfile(t, f, n)
	}
	want := func(flags Layer, name, source string) {
		t.Helper()
		if res, err := f.load(t, flags); err != nil || res.Profile != name || res.ProfileSource != source {
			t.Errorf("got %q from %q (%v), want %q from %q", res.Profile, res.ProfileSource, err, name, source)
		}
	}
	want(Layer{}, "personal", SourceGlobal)
	f.trusted(t, "profile = \"work\"\n")
	want(Layer{}, "work", SourceWorkspace)
	file := f.writePolicy(t, f.workdir, "path = %q\nprofile = \"client\"\n")
	want(Layer{}, "client", "workspace policy "+file)
	want(Layer{Profile: ptr("scratch")}, "scratch", SourceFlag)
	f.writePolicy(t, f.workdir, "path = %q\nprofile = \"gone\"\n")
	if _, err := f.load(t, Layer{}); err == nil || !strings.Contains(err.Error(), file) {
		t.Errorf("a missing profile does not name the policy file: %v", err)
	}
}

// workspace-guard 1.3: a guarded path lies inside the project.
func TestGuardPaths(t *testing.T) {
	for _, key := range []string{"guard_files", "guard_open"} {
		for p, ok := range map[string]bool{"a/b": true, ".git/config": true, "a/../b": true, "/etc": false, "../x": false, ".git/../../x": false, ".": false, "": false, "a/..": false} {
			_, err := Parse("f", []byte(fmt.Sprintf("%s = [%q]\n", key, p)))
			if (err == nil) != ok || (err != nil && (!strings.Contains(err.Error(), key) || !strings.HasPrefix(err.Error(), "f:"))) {
				t.Errorf("%s = %q: %v", key, p, err)
			}
		}
	}
	c := Resolve(Layer{GuardFiles: []string{"a"}, GuardOpen: []string{"x"}}, Layer{GuardFiles: []string{"b"}, GuardOpen: []string{"y"}})
	if strings.Join(c.GuardFiles, "") != "ab" || strings.Join(c.GuardOpen, "") != "xy" {
		t.Errorf("the lists do not extend: %v %v", c.GuardFiles, c.GuardOpen)
	}
	if pf, err := ParseProfile("p", []byte("guard_files = [\"a\"]\n")); err != nil || len(pf.Settings.GuardFiles) != 1 {
		t.Errorf("%+v %v", pf, err)
	}
	if _, err := ParseProfile("p", []byte("guard_open = [\"a\"]\n")); err == nil || !strings.Contains(err.Error(), "guard_open") {
		t.Errorf("guard_open in a profile: %v", err)
	}
}
