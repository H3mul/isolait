package keeper

import (
	"cmp"
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"time"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/daemon"
)

type answer int

const (
	unanswered answer = iota // nobody there, or no way to ask
	yes
	no
	unshown // the terminal is too small for the question
)

// ask puts a question on the session's terminal, or on one that attaches in time. Without a terminal it stays open for
// `isolait approve`.
func (m *machine) ask(ctx context.Context, q attach.Question) answer {
	q.ID = rand.Text()
	wait := time.Minute
	if t, ok := ctx.Deadline(); ok {
		wait = time.Until(t)
	}
	defer context.AfterFunc(ctx, func() { daemon.TakeBack(m.base, m.id, q.ID) })()
	a, err := daemon.Ask(m.base, m.id, q, wait)
	if err != nil {
		fmt.Fprintf(os.Stderr, "a question could not be shown: %v\n", err)
		<-ctx.Done()
	}
	switch a {
	case daemon.Yes:
		return yes
	case daemon.No:
		return no
	case daemon.Unshown:
		return unshown
	}
	return unanswered
}

// shown asks, and does not count a yes that came sooner than anybody can read. The terminal ignores early keys already;
// this is the check on this side.
func (k *Keeper) shown(ctx context.Context, q attach.Question) answer {
	start := k.h.now()
	q.Guard = cmp.Or(time.Duration(k.delay.Load()), attach.AskGuard)
	a := k.h.ask(ctx, q)
	if a == yes && k.h.now().Sub(start) < q.Guard {
		<-ctx.Done()
		return unanswered
	}
	return a
}
