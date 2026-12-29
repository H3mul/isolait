package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/trust"
)

// answer-delay 1.1: a tool's answer is compared with answer_delay, also when it is defined in a file of its own.
func TestAnswerDelay(t *testing.T) {
	for _, c := range []struct {
		global, tool, warns string
		want                time.Duration
	}{
		{"", "6s", "", 5 * time.Second},
		{"", "4s", "more than 5s", 5 * time.Second},
		{"answer_delay = \"2s\"\n", "4s", "", 2 * time.Second},
		{"answer_delay = \"10s\"\n", "8s", "more than 10s", 10 * time.Second},
	} {
		dir := t.TempDir()
		p := Paths{GlobalDir: filepath.Join(dir, "cfg"), StateDir: filepath.Join(dir, "state")}
		os.MkdirAll(filepath.Join(p.GlobalDir, ToolsDir), 0o755)
		os.WriteFile(filepath.Join(p.GlobalDir, FileName), []byte(c.global), 0o600)
		os.WriteFile(filepath.Join(p.GlobalDir, ToolsDir, "x"), []byte("[secret_tool.x]\nanswer = \""+c.tool+"\"\n"), 0o600)
		res, err := Load(p, dir, Layer{}, trust.Open(p.StateDir))
		if err != nil || res.Config.AnswerDelay != c.want {
			t.Errorf("%+v: %v, %v", c, res.Config.AnswerDelay, err)
		}
		if w := strings.Join(res.Warnings, "\n"); strings.Contains(w, "more than") != (c.warns != "") || !strings.Contains(w, c.warns) {
			t.Errorf("%+v: %s", c, w)
		}
	}
}
