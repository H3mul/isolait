//go:build security

package cli

import (
	"regexp"
	"strings"
	"testing"
)

// egress-providers 5.4: only the user's own variables are read, at the start. One that the agent sets changes nothing.
func TestABaseURLSetInTheSessionOpensNothing(t *testing.T) {
	e := newE2E(t)
	if out, err := e.plain("start", "-d", "sh"); err != nil {
		t.Fatal(err, out)
	}
	list, _ := e.plain("list")
	sid := sidRe.FindString(list)
	policy := func() string {
		out, err := e.plain("status", sid)
		if err != nil {
			t.Fatal(err, out)
		}
		return strings.Join(regexp.MustCompile(`(?m)^egress .*$`).FindAllString(out, -1), "\n")
	}
	before := policy()
	x := e.onPTY("--sid", sid, "exec", "--", "sh", "-c", `export OPENAI_BASE_URL=https://example.com; getent hosts example.com || echo not"-"resolved`)
	x.waitFor("not-resolved")
	x.exitCode()
	keep := func(s string) string {
		return strings.TrimSpace(regexp.MustCompile(`(?m)^egress denied.*$`).ReplaceAllString(s, ""))
	}
	if after := policy(); before == "" || keep(after) != keep(before) {
		t.Errorf("the policy changed from\n%s\nto\n%s", before, after)
	}
}
