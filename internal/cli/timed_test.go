package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/daemon"
)

// timed-egress 2.2: what is allowed for a time is not kept, and what held before is.
func TestWhatIsAllowedForATimeIsNotKept(t *testing.T) {
	at := func(kind, target, was string) agentenv.Timed {
		return agentenv.Timed{Kind: kind, Target: target, Was: was, Until: time.Now().Add(time.Hour)}
	}
	st := daemon.Status{Workdir: "/work/p", Ports: []int{80, 3000}, Tools: []daemon.ToolStatus{{Name: "gh", How: "no-ask"}, {Name: "ssh", How: "ask"}, {Name: "kubectl", How: "ask"}},
		Timed: []agentenv.Timed{at("egress", "internet", "safe"), at("host", "a.example", ""), at("port", "3000", ""), at("write", "/workspaces/p/dist", ""), at("tool", "gh", "ask"), at("tool", "ssh", "")}}
	st.Egress = daemon.EgressStatus{Level: "internet", Allow: []string{"a.example", "b.example", "c.example"}, Lent: []string{"c.example"}}
	st.Guard.Opened = []string{"/workspaces/p/dist", "/workspaces/p/x"}
	want := opened{Level: "safe", Allow: []string{"b.example"}, Ports: []int{80}, Open: []string{"/workspaces/p/x"}, Tools: map[string]string{"gh": "ask", "kubectl": "ask"}}
	if got := openedNow(st); text(got) != text(want) {
		t.Errorf("%s\nwant %s", text(got), text(want))
	}
}

func TestForExcludesSave(t *testing.T) {
	d, base := testDeps(t)
	fakeSession(t, base, "/work/p")
	for _, c := range [][]string{{"egress", "internet"}, {"port", "3000"}, {"write", "x"}, {"tool", "gh"}} {
		allow := func(args ...string) error {
			_, err := run(t, d, append(append([]string{"allow"}, c...), args...)...)
			return err
		}
		if err := allow("--for", "1h", "--save"); err == nil || !strings.Contains(err.Error(), "none of the others can be") {
			t.Errorf("%v: %v", c, err)
		}
		for _, bad := range []string{"", "x", "0", "-1h", "200h"} {
			if err := allow("--for", bad); err == nil || !strings.Contains(err.Error(), "--for") {
				t.Errorf("%v --for %q: %v", c, bad, err)
			}
		}
		if _, err := run(t, d, append(append([]string{"deny"}, c...), "--for", "1h")...); err == nil || !strings.Contains(err.Error(), "unknown flag") {
			t.Errorf("deny %v: %v", c, err)
		}
	}
}
