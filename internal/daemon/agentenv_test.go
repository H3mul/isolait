package daemon

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/plan"
)

// agent-awareness 1.1: the sandbox as the sandbox sees it.
func TestAgentPolicyNamesNothingOfTheHost(t *testing.T) {
	var pl plan.Plan
	for _, e := range []plan.Entry{
		{Kind: plan.Workspace, Src: "/home/u/secret-client/shared", Dst: "/workspaces/shared2"},
		{Kind: plan.Mask, Src: "/run/user/1/isolait/empty", Dst: "/workspaces/shared2/.isolait"},
		{Kind: plan.RoTmpfs, Dst: "/usr/lib/wsl/lib"},
		{Kind: plan.Workspace, Src: "/home/u/notes", Dst: "/workspaces/docs", RO: true},
	} {
		if err := pl.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	spec := Spec{ID: "app-1", Profile: "work", Leader: "ctrl-a", HostHome: "/home/u", StateDir: "/home/u/.local/state/isolait", HostEnv: []string{"TOKEN=s3cret"}, EnvNames: []string{"TOKEN"},
		Workdir: "/home/u/secret-client/shared", Limits: Limits{Memory: "8G", Pids: 512}}
	g := GuardStatus{Guarded: []string{"/workspaces/shared2/.git/config"}, Held: []string{"/workspaces/shared2/dist"}, Missing: []string{"/workspaces/shared2/gone"}}
	e := EgressStatus{Level: "tool", Names: []string{"api.example.com"}, Allow: []string{"x.example"}, Deny: []string{"y.example"}, LevelFrom: "/home/u/.config/isolait/config"}
	p := agentPolicy(spec, &pl, g, e, []int{3000})
	b, _ := json.Marshal(p)
	want := `{"schema":1,"generation":0,"updated":"","session":"app-1","profile":"work","leader":"Ctrl-A",` +
		`"mounts":[{"path":"/workspaces/shared2","mode":"rw","read_only":[".git/config"],"held":["dist"]},{"path":"/workspaces/docs","mode":"ro"}],` +
		`"ports":["3000"],"egress":{"level":"tool","allowed":["api.example.com","x.example"],"denied":["y.example"]},"requests":false,"features":{"userns":false},"limits":{"memory":"8G","pids":512}}`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
	for _, no := range []string{"/home", "/run", "secret", "s3cret", "TOKEN", ".isolait", "wsl", "config/isolait"} {
		if strings.Contains(string(b), no) {
			t.Errorf("it names %s", no)
		}
	}
}
