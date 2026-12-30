package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/trust"
)

// docker-tool 2.3: a default of direct asks for docker instead, also with a changed definition.
func TestDockerIsNotDirectByDefault(t *testing.T) {
	p, wd := config.Paths{GlobalDir: t.TempDir(), StateDir: t.TempDir()}, t.TempDir()
	os.WriteFile(filepath.Join(p.GlobalDir, "config"), []byte("[tool_rules]\ndefault = \"direct\"\n"), 0o600)
	res, err := config.Load(p, wd, config.Layer{}, trust.Open(p.StateDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		tool     string
		settings []string
		want     string
	}{{"gh", nil, config.ToolDirect}, {"docker", nil, config.ToolAsk}, {"docker", []string{`egress_allow = ["ghcr.io"]`}, config.ToolAsk}} {
		if w, err := toolWish(res, c.tool, c.settings, ""); err != nil || w.How != c.want {
			t.Errorf("%s %v: %q %v", c.tool, c.settings, w.How, err)
		}
	}
}
