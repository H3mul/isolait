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
	want(t, use(k, "gh", "x"), statusAway, "did not answer")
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
	want(t, ask("1"), statusAway, "the next 5 minutes")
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

// popup-controls 3.1, 3.2: a question that nobody answered may come again, twenty times.
func TestTwentyQuestionsWithoutAnAnswer(t *testing.T) {
	defer func(d time.Duration) { requestWait = d }(requestWait)
	requestWait = 5 * time.Millisecond
	k, f, ask := asking(t)
	go func() {
		for range f.questions {
		}
	}()
	missed := func(n int) {
		t.Helper()
		for i := range n {
			if r := ask("1"); r.Code != statusAway || !strings.Contains(r.Text, "ask again if you still need it") {
				t.Fatalf("%d: %+v", i+1, r)
			}
		}
	}
	missed(maxAway - 1)
	requestWait = 3 * time.Second
	f.replies <- no
	want(t, ask("2"), statusRefused, "refused")
	requestWait = 5 * time.Millisecond
	missed(maxAway - 1) // counted anew
	want(t, ask("1"), statusAway, "Nothing is asked for the next 5 minutes")
	f.pass(2 * time.Minute)
	want(t, ask("1"), statusAway, "the last question had no answer. Nothing is asked for the next 3 minutes")
	f.pass(3 * time.Minute)
	want(t, ask("1"), statusAway, "the user did not answer. Nothing is asked for the next 5 minutes") // one, and again a pause

	gh := k.tools["gh"]
	k.mu.Lock()
	gh.def.Answer = 5 * time.Millisecond
	k.mu.Unlock()
	for i := range maxAway {
		if r := use(k, "gh", "x"); strings.Contains(r.Text, "for the next") != (i == maxAway-1) {
			t.Fatalf("tool, %d: %+v", i+1, r)
		}
	}
	want(t, use(k, "gh", "x"), statusAway, "for the next 5 minutes")
	k.approve("gh", true)
	k.mu.Lock()
	defer k.mu.Unlock()
	if gh.unanswered != 0 {
		t.Error("an answer does not start the count anew")
	}
}
