package keeper

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/toolwire"
)

// timed-egress 3.1, 3.2: a wider network always has a limit, the question shows the time, and a no holds for any time.
func TestRequestForATime(t *testing.T) {
	k, f, _ := asking(t)
	f.do = toolwire.Result{Text: "granted: open"}
	last := func() attach.Question { return f.asked[len(f.asked)-1] }
	f.replies <- yes
	want(t, k.request(toolwire.Ask{Kind: "egress", Target: "internet"}, nil), 0, "It ends in 15 minutes")
	if q := last(); q.Title != "isolait allow egress internet --for 15m" || q.For != "15 minutes" || q.Back || len(q.Saved) > 0 || q.EndsName() != "ephemeral · 15 minutes" {
		t.Errorf("%+v", q)
	}
	if e := f.logged[len(f.logged)-1]; strings.Join(e.Args, " ") != "egress internet --for 15m" {
		t.Errorf("log: %+v", e)
	}
	f.replies <- yes
	want(t, k.request(toolwire.Ask{Kind: "port", Target: "1", For: time.Hour}, nil), 0, "1 hour")
	if q := last(); q.Title != "isolait allow port 1 --for 1h" || len(q.Saved) > 0 {
		t.Errorf("%+v", q)
	}
	f.replies <- yes
	k.request(toolwire.Ask{Kind: "port", Target: "1"}, nil)
	if q := last(); q.Title != "isolait allow port 1" || q.For != "" || !q.Back || len(q.Saved) == 0 {
		t.Errorf("without a time: %+v", q)
	}
	n := len(f.asked)
	want(t, k.request(toolwire.Ask{Kind: "mount", Target: "/a", For: time.Hour}, nil), 1, "without --for")
	want(t, k.request(toolwire.Ask{Kind: "port", Target: "1", For: 1000 * time.Hour}, nil), 1, "7 days")
	want(t, k.request(toolwire.Ask{Kind: "egress", Target: "internet", For: -time.Hour}, nil), 1, "7 days")
	f.replies <- no
	k.request(toolwire.Ask{Kind: "egress", Target: "internet", For: time.Hour}, nil)
	want(t, k.request(toolwire.Ask{Kind: "egress", Target: "internet", For: time.Minute}, nil), statusRefused, "Do not ask again")
	if len(f.asked) != n+1 {
		t.Errorf("%d questions, want 1", len(f.asked)-n)
	}
}

// timed-egress 1.4: at the end a tool is treated as before.
func TestAToolForATime(t *testing.T) {
	k, f, gh := setup(t, config.ToolOff)
	allow := func(what string, d time.Duration) {
		t.Helper()
		if _, err := k.allowFor(gh, what, d, -1); err != nil {
			t.Fatal(err)
		}
	}
	is := func(what, when string) {
		t.Helper()
		k.expire()
		k.mu.Lock()
		defer k.mu.Unlock()
		how := config.ToolOff
		if t := k.tools["gh"]; t != nil {
			how = t.how
		}
		if how != what {
			t.Errorf("%s: %s, want %s", when, how, what)
		}
	}
	for _, was := range []string{config.ToolOff, config.ToolAsk, config.ToolNoAsk} {
		k.set(gh, was)
		allow(config.ToolDirect, time.Hour)
		f.pass(59 * time.Minute)
		is(config.ToolDirect, "before the end")
		if s := k.status(); len(s.Timed) != 1 || s.Timed[0].Target != "gh" {
			t.Errorf("%+v", s.Timed)
		}
		undone := f.undone
		f.pass(time.Minute)
		is(was, "at the end")
		if s := k.status(); f.undone != undone+1 || len(s.Timed) != 0 || len(s.Ended) != 1 {
			t.Errorf("the credential was taken back %d times; %+v", f.undone-undone, s)
		}
	}
	k.set(gh, config.ToolAsk)

	allow(config.ToolNoAsk, time.Hour)
	f.pass(50 * time.Minute)
	allow(config.ToolNoAsk, time.Hour) // a new end
	f.pass(50 * time.Minute)
	is(config.ToolNoAsk, "more time")
	f.pass(10 * time.Minute)
	is(config.ToolAsk, "the new end")

	allow(config.ToolNoAsk, time.Hour)
	allow(config.ToolDirect, time.Hour) // another treatment: what held before both comes back
	f.pass(time.Hour)
	is(config.ToolAsk, "two in a row")

	allow(config.ToolNoAsk, time.Hour)
	allow(config.ToolNoAsk, 0)
	f.pass(time.Hour)
	is(config.ToolNoAsk, "the limit was removed")
	allow(config.ToolNoAsk, time.Hour)
	f.pass(time.Hour)
	is(config.ToolNoAsk, "it was open without a limit")

	allow(config.ToolDirect, time.Hour)
	allow(config.ToolAsk, 0)
	f.pass(time.Hour)
	is(config.ToolAsk, "the user changed it")
	allow(config.ToolNoAsk, time.Hour)
	allow(config.ToolOff, 0)
	f.pass(time.Hour)
	is(config.ToolOff, "the user ended it")
	if s := k.status(); !slices.Contains(s.Off, "gh") || len(s.Timed) != 0 {
		t.Errorf("%+v", s)
	}
}

// When a tool cannot go back it is off, the status says why, and it is tried again.
func TestAToolThatCannotGoBack(t *testing.T) {
	k, f, gh := setup(t, config.ToolDirect)
	k.allowFor(gh, config.ToolNoAsk, time.Hour, -1)
	f.fail = errors.New("the keyring is locked")
	f.pass(time.Hour)
	k.expire()
	s := k.status()
	if len(s.Tools) != 0 || len(s.Timed) != 1 || !strings.Contains(s.Timed[0].Problem, "keyring is locked") || slices.Contains(s.Off, "gh") {
		t.Errorf("%+v", s)
	}
	n := f.secrets
	if k.expire(); f.secrets != n {
		t.Error("tried again at once: it runs a command of the user")
	}
	f.fail = nil
	f.pass(time.Minute)
	k.expire()
	if s := k.status(); len(s.Tools) != 1 || s.Tools[0].How != config.ToolDirect || len(s.Timed) != 0 {
		t.Errorf("%+v", s)
	}
}

func TestATimeThatEndsIsNoChangeByTheUser(t *testing.T) {
	then := agentenv.Egress{Level: "internet", Edits: 2}
	if changedSince(then, agentenv.Egress{Level: "tool", Edits: 2}) {
		t.Error("the end of a time voids a yes")
	}
	if !changedSince(then, agentenv.Egress{Level: "tool", Edits: 3}) {
		t.Error("a change by the user does not")
	}
}

// More time that comes while the end is under way wins, and nothing of it is a data race.
func TestMoreTimeAtTheEnd(t *testing.T) {
	k, f, gh := setup(t, config.ToolAsk)
	k.allowFor(gh, config.ToolNoAsk, time.Hour, -1)
	f.pass(time.Hour)
	k.mu.Lock()
	old := k.tools["gh"]
	k.mu.Unlock()
	k.allowFor(gh, config.ToolNoAsk, time.Hour, -1)
	k.endLimit(old)
	if s := k.status(); len(s.Timed) != 1 || s.Tools[0].How != config.ToolNoAsk {
		t.Errorf("%+v", s)
	}
	done := make(chan bool)
	go func() {
		for range 200 {
			k.expire()
		}
		close(done)
	}()
	for range 200 {
		k.allowFor(gh, config.ToolNoAsk, time.Second, -1)
		f.pass(time.Second)
	}
	<-done
}

// timed-egress 3.1: a yes to a question from before the end of a time counts.
func TestTheEndOfATimeVoidsNoYes(t *testing.T) {
	k, f, gh := setup(t, config.ToolAsk)
	k.allowFor(gh, config.ToolAlways, time.Minute, -1)
	asked := k.rounds["gh"]
	f.pass(time.Minute)
	k.expire()
	if _, err := k.allowFor(gh, config.ToolAlways, time.Hour, asked); err != nil {
		t.Error(err)
	}
}
