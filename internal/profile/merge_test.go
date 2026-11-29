package profile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mergeSource(t *testing.T, declaredJSON string) (decl string, srcs []Source, home, manifest string) {
	t.Helper()
	decl, srcs, home, manifest = layout(t)
	put(t, filepath.Join(decl, "home", ".claude", "settings.json"), declaredJSON, 0o644)
	srcs[0].Merges = []Merge{{Path: ".claude/settings.json", Keys: []string{"enabledPlugins", "model"}}}
	return
}

// keysOf returns the top-level keys of a JSON file with compact values (formatting is not significant).
func keysOf(t *testing.T, path string) map[string]string {
	t.Helper()
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(read(t, path)), &obj); err != nil {
		t.Fatalf("live file is not JSON: %v", err)
	}
	out := map[string]string{}
	for k, v := range obj {
		c, _ := json.Marshal(v)
		out[k] = string(c)
	}
	return out
}

// 3.2: a missing live file is created with only the managed keys.
func TestMergeCreatesWithOnlyTheManagedKeys(t *testing.T) {
	_, srcs, home, manifest := mergeSource(t, `{"enabledPlugins":{"a@m":true},"model":"opus","theme":"dark","other":1}`)
	if _, err := Seed(home, manifest, nil, srcs, Policy{}); err != nil {
		t.Fatal(err)
	}
	got := keysOf(t, filepath.Join(home, ".claude", "settings.json"))
	if len(got) != 2 || got["model"] != `"opus"` || got["enabledPlugins"] != `{"a@m":true}` {
		t.Errorf("created file keys: %v", got)
	}
	m, _ := LoadManifest(manifest)
	if m.Files[".claude/settings.json"].Keys["model"] == "" {
		t.Error("manifest does not record the managed keys")
	}
}

// 3.2: an existing live file keeps its other keys; only the managed keys follow the declared file.
func TestMergeKeepsLiveKeys(t *testing.T) {
	_, srcs, home, manifest := mergeSource(t, `{"enabledPlugins":{"a@m":true},"model":"opus"}`)
	put(t, filepath.Join(home, ".claude", "settings.json"), `{"theme":"light","model":"old","projects":{"x":{}}}`, 0o644)
	if _, err := Seed(home, manifest, nil, srcs, Policy{}); err != nil {
		t.Fatal(err)
	}
	got := keysOf(t, filepath.Join(home, ".claude", "settings.json"))
	if got["theme"] != `"light"` || got["projects"] != `{"x":{}}` {
		t.Errorf("live keys lost: %v", got)
	}
	if got["model"] != `"opus"` || got["enabledPlugins"] != `{"a@m":true}` {
		t.Errorf("managed keys not applied: %v", got)
	}
}

// 3.2: formatting and key order of the declared or live file do not change the result.
func TestMergeIsFormattingAndOrderIndependent(t *testing.T) {
	outputs := map[string]bool{}
	for _, declared := range []string{
		`{"model":"opus","enabledPlugins":{"a@m":true}}`,
		"{\n\t\"enabledPlugins\" : { \"a@m\" : true },\n\n\t\"model\":\"opus\"\n}\n",
	} {
		for _, live := range []string{`{"theme":"dark"}`, "{\n    \"theme\": \"dark\"\n}\n"} {
			_, srcs, home, manifest := mergeSource(t, declared)
			put(t, filepath.Join(home, ".claude", "settings.json"), live, 0o644)
			if _, err := Seed(home, manifest, nil, srcs, Policy{}); err != nil {
				t.Fatal(err)
			}
			outputs[read(t, filepath.Join(home, ".claude", "settings.json"))] = true
		}
	}
	if len(outputs) != 1 {
		t.Errorf("%d different results for equivalent inputs", len(outputs))
	}
}

// 3.2: a non-JSON declared or live file is an error that names the file.
func TestMergeRefusesNonJSON(t *testing.T) {
	_, srcs, home, manifest := mergeSource(t, "not json {")
	if _, err := Seed(home, manifest, nil, srcs, Policy{}); err == nil || !strings.Contains(err.Error(), ".claude/settings.json") {
		t.Errorf("declared non-JSON: %v", err)
	}
	_, srcs, home, manifest = mergeSource(t, `{"model":"x"}`)
	put(t, filepath.Join(home, ".claude", "settings.json"), "garbage", 0o644)
	if _, err := Seed(home, manifest, nil, srcs, Policy{}); err == nil || !strings.Contains(err.Error(), "live file") {
		t.Errorf("live non-JSON: %v", err)
	}
	os.Remove(filepath.Join(home, ".claude", "settings.json"))
}
