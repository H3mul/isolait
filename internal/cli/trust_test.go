package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/trust"
)

func runTrust(t *testing.T, p config.Paths, args ...string) (string, error) {
	t.Helper()
	cmd := trustCmd(func() (config.Paths, error) { return p, nil })
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestTrustThenLoadApplies(t *testing.T) {
	root := t.TempDir()
	p := config.Paths{GlobalDir: filepath.Join(root, "cfg"), StateDir: filepath.Join(root, "state")}
	ws := filepath.Join(root, "ws")
	body := "limits = { pids = 33 }\n"
	if err := os.MkdirAll(filepath.Join(ws, ".isolait"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".isolait", "config"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	tr := trust.Open(p.StateDir)

	res, err := config.Load(p, ws, config.Layer{}, tr)
	if err != nil || res.Config.Limits.Pids == 33 || len(res.Warnings) != 1 {
		t.Fatalf("before trust: %v %+v", err, res)
	}
	out, err := runTrust(t, p, ws)
	if err != nil || !strings.Contains(out, body) || !strings.Contains(out, "trusted sha256:") {
		t.Fatalf("trust: %v %q", err, out)
	}
	res, err = config.Load(p, ws, config.Layer{}, tr)
	if err != nil || res.Config.Limits.Pids != 33 || len(res.Warnings) != 0 {
		t.Fatalf("after trust: %v %+v", err, res)
	}
}

func TestTrustRefusals(t *testing.T) {
	root := t.TempDir()
	p := config.Paths{StateDir: filepath.Join(root, "state")}

	if _, err := runTrust(t, p, root); err == nil || !strings.Contains(err.Error(), "nothing to trust") {
		t.Fatalf("no config: %v", err)
	}

	os.MkdirAll(filepath.Join(root, ".isolait"), 0o755)
	os.WriteFile(filepath.Join(root, ".isolait", "config"), []byte("bogus = 1\n"), 0o644)
	if _, err := runTrust(t, p, root); err == nil || !strings.Contains(err.Error(), "unknown key") {
		t.Fatalf("invalid config trusted: %v", err)
	}
	if ok, _ := trust.Open(p.StateDir).IsTrusted(trust.Sum([]byte("bogus = 1\n"))); ok {
		t.Fatal("an invalid config was recorded as trusted")
	}
}

// reload-config 3.2: the question has the whole file, and the answer counts for the bytes that it showed.
func TestTrustQuestion(t *testing.T) {
	root := t.TempDir()
	p := config.Paths{GlobalDir: filepath.Join(root, "cfg"), StateDir: filepath.Join(root, "state")}
	file := filepath.Join(root, ".isolait", "config")
	os.MkdirAll(filepath.Dir(file), 0o755)
	os.MkdirAll(p.GlobalDir, 0o755)
	os.WriteFile(filepath.Join(p.GlobalDir, "config"), []byte("answer_delay = \"9s\"\n"), 0o600)
	write := func(s string) { os.WriteFile(file, []byte(s), 0o644) }
	ask := func() *trustAsk {
		t.Helper()
		a, err := newTrustAsk(p, root, config.Layer{})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	if ask() != nil {
		t.Error("asked without a file")
	}
	write("env = [\"A\"]\t# \u202enote\r\nclipboard = false\n")
	a := ask()
	if a == nil {
		t.Fatal("not asked")
	}
	text := strings.Join(a.question.Lines, "\n")
	if !strings.HasPrefix(text, "env = [\"A\"]    # ?note\nclipboard = false\n") || !strings.Contains(text, "> env") || a.question.Guard.String() != "9s" || !strings.Contains(a.question.Title, "isolait trust "+root) {
		t.Errorf("%+v", a.question)
	}
	if ask() == nil {
		t.Error("nobody answered, and it is not asked again")
	}
	write("env = [\"B\"]\n") // while the question is open
	if err := a.settle(true); err != nil {
		t.Fatal(err)
	}
	b := ask()
	if b == nil {
		t.Fatal("a yes counts for other bytes")
	}
	if err := b.settle(false); err != nil {
		t.Fatal(err)
	}
	if ask() != nil {
		t.Error("asked again after a no")
	}
	if res, err := config.Load(p, root, config.Layer{}, trust.Open(p.StateDir)); err != nil || res.Untrusted != file || len(res.Config.Env) > 0 || len(res.Warnings) != 1 {
		t.Errorf("after a no: %v %+v", err, res)
	}
	if _, err := runTrust(t, p, root); err != nil {
		t.Fatal(err)
	}
	if res, _ := config.Load(p, root, config.Layer{}, trust.Open(p.StateDir)); res.Untrusted != "" || len(res.Config.Env) != 1 {
		t.Error("isolait trust does not win over the no")
	}
	write("bogus = 1\n")
	if _, err := newTrustAsk(p, root, config.Layer{}); err == nil {
		t.Error("asked about a file that does not load")
	}
}
