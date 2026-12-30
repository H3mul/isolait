package keeper

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
)

// answer-delay 1.2: the host counts no yes before the delay, and tells the box how long it is.
func TestDelayOfAnswer(t *testing.T) {
	for _, delay := range []time.Duration{0, 2 * time.Second, 20 * time.Second} {
		k, f, _ := setup(t, config.ToolAsk)
		f.early = true
		k.delay.Store(int64(delay))
		want := delay
		if delay == 0 {
			want = attach.AskGuard
		}
		for _, late := range []bool{false, true} {
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			go func() {
				<-f.questions
				if f.pass(want - time.Millisecond); late {
					f.pass(time.Millisecond)
				}
				f.replies <- yes
			}()
			if a := k.shown(ctx, attach.Question{}); (a == yes) != late {
				t.Errorf("delay %v, late %v: %v", delay, late, a)
			}
			cancel()
		}
		if got := f.asked[0].Guard; got != want {
			t.Errorf("the box ignores keys for %v, want %v", got, want)
		}
	}
}

// redeclare-grants 3.1: the agent names a mount as it sees it.
func TestPathOnTheMachine(t *testing.T) {
	ms := []daemon.MountInfo{{Path: "/workspaces/app", Src: "/home/me/app"}, {Path: "/workspaces/app2", Src: "/srv/x"}}
	for in, want := range map[string]string{"/workspaces/app": "/home/me/app", "/workspaces/app/": "/home/me/app", "/workspaces/app/a/../b": "/home/me/app/b",
		"/workspaces/app2/c": "/srv/x/c", "/workspaces/none": "/workspaces/none", "/home/me/app": "/home/me/app", "/workspaces/app/../../etc": "/workspaces/app/../../etc", "docs": "docs"} {
		if got := OnMachine(ms, in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// 1.2: before a mount becomes read-only, the sandboxes of tools are gone or named.
func TestLeave(t *testing.T) {
	k, f, _ := setup(t, config.ToolAsk)
	idle, busy, replaced := &fakeBox{f: f, closed: make(chan struct{})}, &fakeBox{f: f, closed: make(chan struct{})}, &fakeBox{f: f, closed: make(chan struct{})}
	k.tools["gh"] = &tool{box: &running{box: idle}}
	k.tools["ssh"] = &tool{box: &running{box: busy, runs: 1}}
	k.left[&running{box: replaced, runs: 1, old: true}] = "kubectl"
	if got := k.leave(); !reflect.DeepEqual(got, []string{"kubectl", "ssh"}) {
		t.Errorf("%v", got)
	}
	select {
	case <-idle.closed:
	default:
		t.Error("the idle sandbox was not ended before the answer")
	}
	if k.tools["gh"].box != nil || k.tools["ssh"].box == nil {
		t.Error("the wrong sandbox was ended")
	}
}

// 1.2: what a command read of the session before a mount changed is not used after it.
func TestNoToolStartsWithAnOldMount(t *testing.T) {
	k, f, _ := setup(t, config.ToolNoAsk)
	f.looked = func() {
		f.mu.Lock()
		f.like.Workspaces = []daemon.Workspace{{Name: "now-read-only"}}
		f.mu.Unlock()
		k.leave()
	}
	if r := use(k, "gh", "x"); r.Code != 7 || len(f.opened) != 1 {
		t.Errorf("%+v, %d sandboxes: one was made with the old mount", r, len(f.opened))
	}
}
