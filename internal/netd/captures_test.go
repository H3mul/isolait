package netd

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// captureDir holds the reviewed name lists of the supported tools (docs/security-tests.md, "Provider data"): one file
// per command basename, one host name per line, a leading "#" for comments.
const captureDir = "testdata/captures"

// uncoveredCaptureNames checks every capture in dir against the providers its command maps to, or against the provider it is named after: a name the mapped
// providers do not cover, or a name under a user-content platform, is reported. It returns the offending names per
// command and the number of captures read.
func uncoveredCaptureNames(dir string, cat *Catalog) (map[string][]string, int, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.txt"))
	if err != nil {
		return nil, 0, err
	}
	bad := map[string][]string{}
	for _, f := range files {
		cmd := strings.TrimSuffix(filepath.Base(f), ".txt")
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, 0, err
		}
		var provs []*Provider
		names, ok := cat.ShippedTools(cmd)
		if !ok { // a capture of a tool that is no agent is named after its provider: npm, pypi, github
			names = []string{cmd}
		}
		if ps, err := cat.Resolve(names); err == nil {
			provs = ps
		}
		for _, line := range strings.Split(string(data), "\n") {
			n := strings.TrimSpace(line)
			if n == "" || strings.HasPrefix(n, "#") {
				continue
			}
			if userContentOf(n) != "" || !coveredBy(n, provs) {
				bad[cmd] = append(bad[cmd], n)
			}
		}
	}
	for cmd := range bad {
		sort.Strings(bad[cmd])
	}
	return bad, len(files), nil
}

func coveredBy(name string, provs []*Provider) bool {
	for _, p := range provs {
		for _, h := range p.Hosts {
			if h.MatchName(name) {
				return true
			}
		}
	}
	return false
}

// The recorded captures of the supported tools must be covered by the sets their command maps to. Until the
// maintainer records them (a manual step before a release), there is nothing to check, and the test says so.
func TestCapturesAreCoveredByTheirProviders(t *testing.T) {
	if _, err := os.Stat(captureDir); err != nil {
		t.Skip("no captures recorded yet: the maintainer records them with learn mode before a release (docs/security-tests.md, Provider data)")
	}
	cat, err := NewCatalog(nil)
	if err != nil {
		t.Fatal(err)
	}
	bad, n, err := uncoveredCaptureNames(captureDir, cat)
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Skip("the capture directory is empty: no tool has been recorded yet")
	}
	for cmd, names := range bad {
		t.Errorf("%s: recorded names not covered by its providers: %s", cmd, strings.Join(names, ", "))
	}
}

// The check itself: a covered name passes, an uncovered one and a user-content one are reported, per command.
func TestCaptureCheckReportsUncoveredNames(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "claude.txt"), []byte("# recorded\napi.anthropic.com\nevil.example\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "npm.txt"), []byte("registry.npmjs.org\nfoo.github.io\n"), 0o644)
	cat, err := NewCatalog(nil)
	if err != nil {
		t.Fatal(err)
	}
	bad, n, err := uncoveredCaptureNames(dir, cat)
	if err != nil || n != 2 {
		t.Fatalf("read %d captures: %v", n, err)
	}
	if strings.Join(bad["claude"], ",") != "evil.example" {
		t.Errorf("claude: %v", bad["claude"])
	}
	if strings.Join(bad["npm"], ",") != "foo.github.io" {
		t.Errorf("npm: %v", bad["npm"])
	}
}
