package keeper

import (
	"context"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
)

// reload-config 1.3: the check on this side has the new time for the next question.
func TestReloadedDelay(t *testing.T) {
	k, f, _ := setup(t, config.ToolAsk)
	f.early = true
	for _, c := range []struct {
		delay, after time.Duration
		counts       bool
	}{{2 * time.Second, 3 * time.Second, true}, {10 * time.Second, 3 * time.Second, false}, {time.Second, 3 * time.Second, true}} {
		k.reload(daemon.Status{RequestsWanted: true, AnswerDelay: c.delay})
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		go func() { <-f.questions; f.pass(c.after); f.replies <- yes }()
		if a := k.shown(ctx, attach.Question{}); (a == yes) != c.counts {
			t.Errorf("%+v: %v", c, a)
		}
		cancel()
	}
}
