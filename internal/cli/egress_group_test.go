package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/ctl"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/session"
)

// egressSession is a session whose control socket answers status with st, and records every egress request.
func egressSession(t *testing.T, base string, st daemon.EgressStatus) (id string, requests func() [][]string) {
	t.Helper()
	workdir := t.TempDir()
	id, err := session.Create(base, workdir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ctl.Listen(session.SocketPath(base, id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	os.WriteFile(filepath.Join(session.Dir(base, id), "pid"), []byte("1\n"), 0o600)
	var mu sync.Mutex
	var seen [][]string
	status := daemon.Status{ID: id, State: "idle", Profile: "work", Started: time.Now(), Workdir: workdir, Egress: st}
	go srv.Serve(func(r ctl.Request) (any, error) {
		switch r.Op {
		case "status":
			return status, nil
		case "egress":
			mu.Lock()
			if r.Args[0] != "undeny" { // before each entry that is typed: TestDenialIsTakenBackByTheUserOnly
				seen = append(seen, r.Args)
			}
			mu.Unlock()
			return st, nil
		}
		return "ok", nil
	})
	return id, func() [][]string { mu.Lock(); defer mu.Unlock(); return append([][]string(nil), seen...) }
}

// `isolait egress` alone prints its help; `providers` lists every source: shipped, extended and user.
func TestEgressProvidersListsEverySource(t *testing.T) {
	d, base := testDeps(t)
	if err := os.MkdirAll(filepath.Join(base, "cfg"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(base, "cfg", "config"), []byte(
		"[egress_provider.corp]\ndescription = \"company gateway\"\nhosts = [\"llm.corp.example\"]\n"+
			"[egress_provider.anthropic]\nhosts = [\"proxy.corp.example\"]\n"), 0o644)
	out, err := run(t, d, "egress")
	if err != nil || !strings.Contains(out, "Usage:") {
		t.Errorf("egress without arguments: %v\n%s", err, out)
	}
	out, err = run(t, d, "egress", "providers")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"anthropic (extended)", "shipped", "proxy.corp.example", // extension: shown as extended, keeps its shipped hosts
		"corp", "user", "llm.corp.example", "company gateway",
		"npm", "yes", "openai", "no",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("providers output lacks %q:\n%s", want, out)
		}
	}
}

// `egress status` says where the level came from, which providers were selected and why, and the entries.
func TestEgressStatusShowsSources(t *testing.T) {
	d, base := testDeps(t)
	id, _ := egressSession(t, base, daemon.EgressStatus{Level: "tool", LevelFrom: "profile work",
		Providers: []config.ProviderUse{{Name: "anthropic", From: []string{"profile work", "command claude"}}},
		Names:     []string{"api.anthropic.com", "console.anthropic.com"}, Allow: []string{"api.example.com"}})
	out, err := run(t, d, "egress", "status", id)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"level      tool (from profile work)", "provider   anthropic (from profile work; command claude)",
		"tool set   2 host names", "allow    api.example.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}
}

// `allow egress NAME` and `deny egress NAME` send one host entry per host of the provider, in the order of the set.
func TestAllowAndDenyEgressExpandProviderNames(t *testing.T) {
	d, base := testDeps(t)
	id, requests := egressSession(t, base, daemon.EgressStatus{Level: "tool"})
	if _, err := run(t, d, "allow", "egress", "anthropic", "--sid", id); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"allow", "host:api.anthropic.com", "0s"}, {"allow", "host:console.anthropic.com", "0s"}, {"allow", "host:platform.claude.com", "0s"}, {"allow", "host:claude.ai", "0s"}}
	if got := requests(); !reflect.DeepEqual(got, want) {
		t.Errorf("allow egress anthropic sent %v, want %v", got, want)
	}
	if _, err := run(t, d, "deny", "egress", "anthropic", "--sid", id); err != nil {
		t.Fatal(err)
	}
	// a name that is not a provider goes to the daemon as written, which refuses it
	if _, err := run(t, d, "allow", "egress", "nope", "--sid", id); err != nil {
		t.Fatal(err)
	}
	want = append(want, [][]string{{"deny", "host:api.anthropic.com", "0s"}, {"deny", "host:console.anthropic.com", "0s"}, {"deny", "host:platform.claude.com", "0s"}, {"deny", "host:claude.ai", "0s"}, {"allow", "nope", "0s"}}...)
	if got := requests(); !reflect.DeepEqual(got, want) {
		t.Errorf("sequence %v, want %v", got, want)
	}
}

// learnSession is a session whose control socket serves a learn-mode recording (and status with no refusals).
func learnSession(t *testing.T, base string, recs []netd.Learned) string {
	t.Helper()
	workdir := t.TempDir()
	id, err := session.Create(base, workdir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ctl.Listen(session.SocketPath(base, id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	os.WriteFile(filepath.Join(session.Dir(base, id), "pid"), []byte("1\n"), 0o600)
	status := daemon.Status{ID: id, State: "idle", Started: time.Now(), Workdir: workdir, Egress: daemon.EgressStatus{Level: "internet", Learn: true}}
	go srv.Serve(func(r ctl.Request) (any, error) {
		switch r.Op {
		case "status":
			return status, nil
		case "egress-learn":
			return recs, nil
		}
		return "ok", nil
	})
	return id
}

// `egress log --learn` lists the recording with its counts; `--json` prints it; `egress suggest` prints the policy
// with the destination hint, and --for takes only tool or safe.
func TestEgressLearnLog(t *testing.T) {
	d, base := testDeps(t)
	t0 := time.Unix(0, 0)
	recs := []netd.Learned{
		{Kind: "dns", What: "api.anthropic.com", Addrs: []string{"8.8.8.8"}, Count: 3, First: t0, Last: t0, Tool: "allowed", Safe: "allowed"},
		{Kind: "dns", What: "internal.example.com", Addrs: []string{"8.8.4.4"}, Count: 1, First: t0, Last: t0, Tool: "refused: not in the tool set", Safe: "refused: not in the tool or safe set"},
		{Kind: "connect", What: "8.8.4.4:443", Name: "internal.example.com", Count: 1, BytesOut: 12, BytesIn: 34, First: t0, Last: t0, Tool: "allowed", Safe: "allowed"},
	}
	id := learnSession(t, base, recs)
	out, err := run(t, d, "egress", "log", "--learn", id)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"dns", "api.anthropic.com", "refused: not in the tool set", "connect", "12/34"} {
		if !strings.Contains(out, want) {
			t.Errorf("log --learn lacks %q:\n%s", want, out)
		}
	}
	out, err = run(t, d, "egress", "log", "--learn", "--json", id)
	if err != nil || !strings.Contains(out, `"what":"internal.example.com"`) {
		t.Errorf("log --learn --json: %v\n%s", err, out)
	}
}

// `egress suggest` prints the policy for the recording, with the destination hint, and --for takes only tool or safe.
func TestEgressSuggest(t *testing.T) {
	d, base := testDeps(t)
	t0 := time.Unix(0, 0)
	recs := []netd.Learned{
		{Kind: "dns", What: "api.anthropic.com", Addrs: []string{"8.8.8.8"}, Count: 3, First: t0, Last: t0, Tool: "allowed", Safe: "allowed"},
		{Kind: "dns", What: "internal.example.com", Addrs: []string{"8.8.4.4"}, Count: 1, First: t0, Last: t0, Tool: "refused: not in the tool set", Safe: "refused: not in the tool or safe set"},
	}
	id := learnSession(t, base, recs)
	out, err := run(t, d, "egress", "suggest", id)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`egress = "tool"`, `egress_providers = ["anthropic"]`, `egress_allow = ["internal.example.com"]`, "paste into"} {
		if !strings.Contains(out, want) {
			t.Errorf("suggest lacks %q:\n%s", want, out)
		}
	}
	if _, err := run(t, d, "egress", "suggest", "--for", "lan", id); err == nil {
		t.Error("--for lan was accepted")
	}
}

// The learn start line says what learn mode does; a recording file is named when one is asked for.
func TestLearnStartLine(t *testing.T) {
	lines := egressLines(config.EgressConfig{Level: "internet", Learn: true, Record: "/tmp/r.json"}, nil)
	if !strings.HasPrefix(lines[0], "egress: learn (internet, recording): nothing is refused") || !strings.Contains(lines[0], "/tmp/r.json") {
		t.Errorf("learn start line: %q", lines[0])
	}
}

// --egress-record needs --egress learn, and that is refused before anything starts.
func TestEgressRecordNeedsLearn(t *testing.T) {
	d, _ := testDeps(t)
	_, err := run(t, d, "start", "--egress-record", "/tmp/r.json", "sh")
	if err == nil || !strings.Contains(err.Error(), "--egress learn") {
		t.Errorf("--egress-record without learn: %v", err)
	}
}

// timed-egress 2.1: every host of a provider gets the same time.
func TestAllowAProviderForATime(t *testing.T) {
	d, base := testDeps(t)
	id, requests := egressSession(t, base, daemon.EgressStatus{Level: "tool"})
	if _, err := run(t, d, "allow", "egress", "anthropic", "--for", "1h", "--sid", id); err != nil {
		t.Fatal(err)
	}
	got := requests()
	for _, r := range got {
		if r[0] == "allow" && r[2] != "1h0m0s" {
			t.Errorf("%v", r)
		}
	}
	if len(got) < 4 {
		t.Errorf("%v", got)
	}
}
