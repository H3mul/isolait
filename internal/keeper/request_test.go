package keeper

import (
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/toolwire"
)

func init() { requestWait = 3 * time.Second }

func asking(t *testing.T) (*Keeper, *fake, func(target string) toolwire.Result) {
	k, f, _ := setup(t, config.ToolAsk)
	k.requests.on = true
	return k, f, func(target string) toolwire.Result {
		return k.request(toolwire.Ask{Kind: "port", Target: target}, nil)
	}
}

func want(t *testing.T, r toolwire.Result, code int, text string) {
	t.Helper()
	if r.Code != code || !strings.Contains(r.Text, text) {
		t.Errorf("%+v, want %d with %q", r, code, text)
	}
}

// agent-requests 1.7: each outcome has its own status and text, and nothing is asked that was refused.
func TestRequestOutcomes(t *testing.T) {
	k, f, ask := asking(t)
	f.do = toolwire.Result{Text: "granted: open"}
	f.replies <- yes
	want(t, ask("1"), 0, "granted")
	if f.changes != 1 {
		t.Errorf("a granted request was noted %d times", f.changes)
	}
	f.do = toolwire.Refused(1, "it failed")
	f.replies <- yes
	want(t, ask("1"), 1, "it failed")
	want(t, k.request(toolwire.Ask{Kind: "level", Target: "lan"}, nil), 1, "type it")

	n := len(f.questions)
	f.replies <- no
	want(t, ask("2"), statusRefused, "Do not ask again")
	want(t, ask("2"), statusRefused, "go on without it")
	if len(f.questions) != n+1 {
		t.Error("the same request was shown again after a no")
	}
	f.replies <- no
	f.replies <- no
	ask("3")
	ask("4")
	want(t, ask("5"), statusRefused, "none is shown any more")
	if len(f.questions) != n+3 || !strings.HasPrefix(k.status().Requests, "off") {
		t.Errorf("after three noes: %d questions, %s", len(f.questions)-n, k.status().Requests)
	}
	if e := f.logged[len(f.logged)-1]; e.Tool != "request" || e.Decision != "not asked" || strings.Join(e.Args, " ") != "port 5" {
		t.Errorf("log: %+v", e)
	}

	k.requests.on = false
	want(t, ask("6"), 1, "off in this session")
	if k.status().Requests == daemon.RequestsOn {
		t.Error("requests are off, and the status says on")
	}
}

// A yes that comes before anybody can have read the question grants nothing, for a tool either.
func TestAnEarlyYesDoesNotCount(t *testing.T) {
	k, f, ask := asking(t)
	f.early = true
	f.do = toolwire.Result{Text: "granted"}
	t.Run("request", func(t *testing.T) {
		gone := make(chan struct{})
		time.AfterFunc(300*time.Millisecond, func() { close(gone) })
		f.replies <- yes
		want(t, k.request(toolwire.Ask{Kind: "port", Target: "1"}, gone), statusAway, "")
	})
	k.tools["gh"].def.Answer = 300 * time.Millisecond
	f.replies <- yes
	want(t, use(k, "gh", "x"), statusAway, "away")
	_ = ask
}

// A yes for a command that has ended grants nothing.
func TestAYesForAnEndedCommand(t *testing.T) {
	k, f, _ := asking(t)
	f.do = toolwire.Result{Text: "granted"}
	gone := make(chan struct{})
	close(gone)
	f.replies <- yes
	want(t, k.request(toolwire.Ask{Kind: "port", Target: "1"}, gone), statusAway, "")
	if f.changes != 0 {
		t.Error("granted")
	}
}

func TestRequestsDoNotNag(t *testing.T) {
	k, f, ask := asking(t)
	gone, res := make(chan struct{}), make(chan toolwire.Result, 1)
	go func() { res <- k.request(toolwire.Ask{Kind: "port", Target: "1"}, gone) }()
	<-f.questions
	want(t, ask("2"), statusAway, "another question")
	close(gone) // the agent ends its command, and starts it again to ring the bell
	want(t, <-res, statusAway, "did not answer")
	want(t, ask("1"), statusAway, "a short time ago")
	if len(f.questions) != 0 {
		t.Error("asked again at once")
	}
	f.pass(awayPause)
	go func() { res <- ask("1") }()
	<-f.questions
	k.end() // the session ends while the question is open
	start := time.Now()
	want(t, <-res, statusAway, "")
	if time.Since(start) > requestWait/2 {
		t.Error("the question outlives the session")
	}
	want(t, ask("3"), statusAway, "ending")
}
