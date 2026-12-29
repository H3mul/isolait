package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/trust"
)

// reload-config 2.3: it is decided for every key what a reload does with it.
func TestEveryKeyHasItsTime(t *testing.T) {
	at := map[string]int{}
	for _, k := range append(AtReload, WhenUsed...) {
		at[k]++
	}
	for k := range (Result{}).AtStart() {
		at[k]++
	}
	keys := func(v any, before string) {
		for i, r := 0, reflect.TypeOf(v); i < r.NumField(); i++ {
			if k := before + r.Field(i).Tag.Get("toml"); k != "limits" {
				if at[k] != 1 {
					t.Errorf("%s is %d times in AtReload, WhenUsed and AtStart, not once", k, at[k])
				}
				delete(at, k)
			}
		}
	}
	keys(Layer{}, "")
	keys(LimitsLayer{}, "limits.")
	if len(at) > 0 {
		t.Errorf("no such keys: %v", at)
	}
}

func TestAtStartIsWithoutFlags(t *testing.T) {
	p, dir := Paths{GlobalDir: t.TempDir(), StateDir: t.TempDir()}, t.TempDir()
	values := func(global string, flags Layer) map[string]string {
		t.Helper()
		os.WriteFile(filepath.Join(p.GlobalDir, FileName), []byte(global), 0o600)
		r, err := Load(p, dir, flags, trust.Open(p.StateDir))
		if err != nil {
			t.Fatal(err)
		}
		return r.AtStart()
	}
	diff := func(a, b map[string]string) (out []string) {
		for k := range a {
			if a[k] != b[k] {
				out = append(out, k)
			}
		}
		return out
	}
	level := "internet"
	was := values("", Layer{})
	if d := diff(was, values("", Layer{Egress: &level, EgressAllow: []string{"a.example"}, Env: []string{"X"}})); d != nil {
		t.Errorf("a flag counts: %v", d)
	}
	if d := diff(was, values("leader = \"ctrl-a\"\nanswer_delay = \"9s\"\nhints = false\negress = \"tool\"\n", Layer{})); d != nil {
		t.Errorf("no difference for a start, or the default written out: %v", d)
	}
	for _, line := range []string{"env = [\"X\"]", "egress_provider = { corp = { description = \"x\", hosts = [\"llm.corp.example\"] } }", "tool_access = { gh = \"ask\" }", "[limits]\nmemory = \"8G\""} {
		if d := diff(was, values(line, Layer{})); len(d) != 1 || !strings.Contains(line, d[0][strings.Index(d[0], ".")+1:]) {
			t.Errorf("%s: %v", line, d)
		}
	}
}
