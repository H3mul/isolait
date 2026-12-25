package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/netd"
)

// workspace-policy 2.1: edit creates a file that only names the project, opens it, and says at once what a start would
// refuse; list shows every file and marks a project that is gone.
func TestWorkspaceEditAndList(t *testing.T) {
	d, base := testDeps(t)
	ws := filepath.Join(base, "api")
	os.Mkdir(ws, 0o755)
	file, real, err := config.PolicyPath(filepath.Join(base, "cfg"), ws)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("EDITOR", "")
	out, err := run(t, d, "workspace", "edit", ws)
	if err != nil || strings.TrimSpace(out) != file {
		t.Fatalf("without an editor: %v %q, want %s", err, out, file)
	}
	b, _ := os.ReadFile(file)
	if l, err := config.ParsePolicy(file, real, b); err != nil || l.Egress != nil || strings.Count(string(b), "\n") != 1 {
		t.Errorf("a new policy file holds more than its path: %q %v", b, err)
	}

	editor := filepath.Join(base, "ed")
	os.WriteFile(editor, []byte("#!/bin/sh\necho 'egress = \"lan\"' >> \"$1\"\n"), 0o755)
	t.Setenv("EDITOR", editor)
	if out, err := run(t, d, "workspace", "edit", ws); err != nil {
		t.Errorf("with an editor: %v %q", err, out)
	}
	if out, err := run(t, d, "workspace", "edit", ws); err == nil || !strings.Contains(err.Error(), file) { // egress twice: malformed
		t.Errorf("an edit that breaks the file is not reported: %v %q", err, out)
	}
	if _, err := run(t, d, "workspace", "edit", editor); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("edit of a file: %v", err)
	}

	t.Setenv("EDITOR", "")
	gone := filepath.Join(base, "gone")
	os.Mkdir(gone, 0o755)
	run(t, d, "workspace", "edit", gone)
	os.Remove(gone)
	os.WriteFile(file, b, 0o644)
	out, err = run(t, d, "workspace", "list")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "/gone ") && !strings.Contains(line, "missing") || strings.Contains(line, "/api ") && !strings.Contains(line, " ok ") {
			t.Errorf("list: %q", line)
		}
	}
	if !strings.Contains(out, "/gone ") || !strings.Contains(out, "/api ") {
		t.Errorf("list lacks a file:\n%s", out)
	}
	if out, _ := run(t, d, "workspace"); !strings.Contains(out, "edit") || !strings.Contains(out, "list") {
		t.Errorf("no help without a subcommand: %q", out)
	}
}

// 2.2: a refused private address says how to keep it open for the project; a public one does not.
func TestRefusedPrivateAddressNamesThePolicyFile(t *testing.T) {
	var b strings.Builder
	refusalLines(&b, []netd.Refusal{{What: "192.168.1.50:80", Suggest: "isolait allow egress cidr:192.168.1.50"}})
	if !strings.Contains(b.String(), "this session only") || !strings.Contains(b.String(), "isolait workspace edit") {
		t.Errorf("private: %q", b.String())
	}
	b.Reset()
	refusalLines(&b, []netd.Refusal{{What: "8.8.8.8:80", Suggest: "isolait allow egress cidr:8.8.8.8"}})
	if strings.Contains(b.String(), "workspace edit") {
		t.Errorf("public: %q", b.String())
	}
}

// 2.2: trust highlights egress_providers like the other keys that widen the network.
func TestTrustHighlightsProviders(t *testing.T) {
	if s := securityBlock(config.Layer{EgressProviders: []string{"github"}}); !strings.Contains(s, "> egress_providers [github]") {
		t.Errorf("%q", s)
	}
}
