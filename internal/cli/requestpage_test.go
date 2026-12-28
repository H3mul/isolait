package cli

import (
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/trust"
)

// request-tools 5.1, 5.2: every kind of request and every key of a tool is on the page, and its examples are accepted.
func TestTheRequestPage(t *testing.T) {
	p := config.Paths{GlobalDir: t.TempDir(), StateDir: t.TempDir()}
	res, err := config.Load(p, t.TempDir(), config.Layer{}, trust.Open(p.StateDir))
	if err != nil {
		t.Fatal(err)
	}
	kinds := strings.Split(strings.Fields(requestCmd().Use)[1], "|")
	for _, k := range kinds {
		for name, text := range map[string]string{"page": agentenv.Requests, "text at the start": agentenv.Notes} {
			if !strings.Contains(text, "isolait request "+k+" ") {
				t.Errorf("the %s does not name %s", name, k)
			}
		}
	}
	if requestCmd().Long != agentenv.Requests {
		t.Error("the help is another text")
	}
	tail := regexp.MustCompile(`\s{2,}\S.*$`)
	keys, asks := []string{}, 0
	for _, l := range strings.Split(agentenv.Requests, "\n") {
		if line, ok := strings.CutPrefix(l, "  isolait request "); ok {
			out, err := exec.Command("sh", "-c", "HOME=/home/you; printf '%s\\n' "+tail.ReplaceAllString(line, "")).Output()
			args := strings.Split(strings.TrimSpace(string(out)), "\n")
			if err != nil || !slices.Contains(kinds, args[0]) {
				t.Errorf("%q: %v", line, err)
				continue
			}
			asks++
			if len(args) > 2 && args[0] == "tool" {
				if _, err := res.DraftTool(args[1], args[2:]); err != nil {
					t.Errorf("%q: %v", line, err)
				}
			}
		} else if key, _, ok := strings.Cut(strings.TrimPrefix(l, "  "), " = "); ok && regexp.MustCompile(`^[a-z_]+$`).MatchString(key) {
			i := strings.LastIndexAny(l[:min(len(l), 49)], `"}]`)
			if strings.Contains(l, " = true") {
				i = strings.Index(l, " = true") + 6
			}
			if _, err := res.DraftTool("acli", []string{strings.TrimSpace(l[:i+1])}); err != nil {
				t.Errorf("%q: %v", l, err)
			}
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	if want := []string{"answer", "egress_allow", "egress_providers", "files", "idle", "max", "refuse", "secret_env", "ssh_agent"}; !slices.Equal(keys, want) || asks != 9 {
		t.Errorf("%d requests, keys %q, want %q", asks, keys, want)
	}
}

// request-tools 2.4: the leader prompt takes the settings as a shell does.
func TestToolSettingsInThePrompt(t *testing.T) {
	got, err := tokenize(`allow tool kubectl 'egress_allow = ["10.0.0.5"]' 'secret_env = { A = "pass show x" }'`)
	if want := []string{"allow", "tool", "kubectl", `egress_allow = ["10.0.0.5"]`, `secret_env = { A = "pass show x" }`}; err != nil || !slices.Equal(got, want) {
		t.Errorf("%q %v", got, err)
	}
}
