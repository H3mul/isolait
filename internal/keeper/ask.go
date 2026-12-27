package keeper

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/daemon"
)

type answer int

const (
	unanswered answer = iota // nobody there, or no way to ask
	yes
	no
)

// ask puts a question on the session's terminal, or on one that attaches in time. Without a terminal it stays open for
// `isolait approve`.
func (m *machine) ask(ctx context.Context, title, text string) answer {
	q := attach.Question{ID: rand.Text(), Title: title, Lines: append(strings.Split(text, "\n"), "Session "+m.id+" in "+clean(m.workdir, 200))}
	wait := time.Minute
	if t, ok := ctx.Deadline(); ok {
		wait = time.Until(t)
	}
	defer context.AfterFunc(ctx, func() { daemon.TakeBack(m.base, m.id, q.ID) })()
	y, ok, err := daemon.Ask(m.base, m.id, q, wait)
	switch {
	case err != nil:
		fmt.Fprintf(os.Stderr, "a question could not be shown: %v\n", err)
		<-ctx.Done()
	case ok && y:
		return yes
	case ok:
		return no
	}
	return unanswered
}

// shown asks, and does not count a yes that came sooner than anybody can read. The terminal ignores early keys already;
// this is the check on this side.
func (k *Keeper) shown(ctx context.Context, title, text string) answer {
	start := k.h.now()
	a := k.h.ask(ctx, title, text)
	if a == yes && k.h.now().Sub(start) < attach.AskGuard {
		<-ctx.Done()
		return unanswered
	}
	return a
}
