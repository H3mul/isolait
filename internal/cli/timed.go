package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/spf13/cobra"
)

// withFor adds --for to a command that allows something.
func withFor(c *cobra.Command) *cobra.Command {
	c.Flags().String("for", "", "end this by itself after a time such as 15m or 1h30m (default: when the session ends)")
	c.MarkFlagsMutuallyExclusive("for", "save")
	return c
}

// limitOf is the time that --for gives; 0 is no limit.
func limitOf(cmd *cobra.Command) (time.Duration, error) {
	f := cmd.Flags().Lookup("for")
	if f == nil || !f.Changed {
		return 0, nil
	}
	d, err := config.ParseTime(f.Value.String())
	if err != nil {
		return 0, fmt.Errorf("--for: %w", err)
	}
	return d, nil
}

// sayLimits tells the user when what was allowed for a time ends, and what is open without a limit and stays so.
func sayLimits(w io.Writer, base, id, kind string, targets ...string) {
	st, err := daemon.Query(base, id)
	if err != nil {
		return
	}
	var ends, stays []string
	when := ""
	for _, x := range targets {
		i := slices.IndexFunc(st.Timed, func(t agentenv.Timed) bool { return t.Kind == kind && t.Target == x })
		if i < 0 {
			stays = append(stays, x)
			continue
		}
		ends, when = append(ends, x), st.Timed[i].When(time.Now())
	}
	if len(ends) > 0 {
		fmt.Fprintf(w, "%s: %s\n", printable(strings.Join(ends, ", ")), when)
	}
	if len(stays) > 0 {
		fmt.Fprintf(w, "%s: open without a time limit already, and stays so; --for changed nothing\n", printable(strings.Join(stays, ", ")))
	}
}

// timedLine is a grant that ends by itself, for the status.
func timedLine(t agentenv.Timed, now time.Time) string {
	s := t.Kind + " " + t.Target + ": " + t.When(now)
	switch {
	case t.Problem != "":
		s += "; not ended yet: " + t.Problem
	case t.Was != "":
		s += ", then " + t.Was
	case t.Kind == "tool":
		s += ", then not allowed"
	}
	return printable(s)
}

// timedTargets are the targets of one kind that end by themselves.
func timedTargets(st daemon.Status, kind string) (out []string) {
	for _, t := range st.Timed {
		if t.Kind == kind {
			out = append(out, t.Target)
		}
	}
	return out
}
