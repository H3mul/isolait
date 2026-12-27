package cli

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/relay"
	"github.com/H3mul/isolait/internal/sandbox"
	"github.com/H3mul/isolait/internal/toolwire"
	"github.com/spf13/cobra"
)

// requestCmd is for the agent: it asks the user for one change of the session and waits for the answer.
func requestCmd() *cobra.Command {
	return &cobra.Command{
		Use: "request port|host|write TARGET", Short: "Inside a session: ask the user for one port, one host name or one held folder", Args: cobra.ExactArgs(2),
		Long: "Shows the user a question in the session's terminal and waits up to a minute for the answer. The user sees what you ask\n" +
			"for, not why: say that in the chat. Exits 0 when it is granted, 77 when the user refused, 75 when nobody answered or\n" +
			"cannot be asked now, and 1 when it cannot be requested or failed. A grant holds until the session ends.",
		Example: "  isolait request port 3000\n  isolait request host docs.example.com\n  isolait request write dist",
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := os.Getenv("ISOLAIT_ENV")
			if dir == "" {
				return errors.New("isolait request is for an agent inside a session; here, type isolait allow")
			}
			p, err := agentenv.Load(dir)
			if err != nil {
				return err
			}
			kind, target := args[0], args[1]
			if kind == "write" { // a relative path or a link means something only in here
				a, err := p.Check("path", target, true)
				if err != nil {
					return err
				}
				target = a.Target
			}
			say := func(code int, text string) error {
				w := cmd.OutOrStdout()
				if code != 0 {
					w = cmd.ErrOrStderr()
				}
				fmt.Fprintln(w, printable(text))
				if code != 0 {
					return &ExitError{Code: code}
				}
				return nil
			}
			if !p.Requests {
				check := map[string]string{"write": "path"}[kind]
				if check == "" {
					check = kind
				}
				a, err := p.Check(check, target, true)
				switch {
				case err != nil:
					return err
				case a.Granted && a.Fix == "":
					return say(0, "granted already: "+a.Why)
				case a.Fix == "":
					return say(1, "requests are off in this session, and no command would grant it: "+a.Why)
				}
				return say(1, "requests are off in this session. Tell the user what you need and why; they can type: isolait "+a.Fix)
			}
			sig := make(chan os.Signal, 1)
			signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
			stop := make(chan struct{})
			go func() { <-sig; close(stop) }()
			res, err := toolwire.Run(sandbox.StandInDir+"/.sock", toolwire.Request{Ask: &toolwire.Ask{Kind: kind, Target: target}},
				[]*os.File{os.Stdin, os.Stdout, os.Stderr}, nil, stop)
			if err != nil {
				return fmt.Errorf("the user could not be asked: %w", err)
			}
			return say(res.Code, res.Text)
		},
	}
}

// approveRequest answers the question that waits, from another terminal than the session's own.
func approveRequest(cmd *cobra.Command, d deps, base, id string, no bool) error {
	q, err := daemon.OpenQuestion(base, id)
	if err != nil {
		return err
	}
	if q == nil {
		return fmt.Errorf("no question is waiting in session %s", id)
	}
	if !no {
		if d.prompt {
			return errors.New("the question is shown here when this closes")
		}
		in, _, err := terminalFiles(cmd)
		if err != nil {
			return err
		}
		yes, err := relay.AskHere(in, *q, attach.AskGuard, func() bool {
			now, err := daemon.OpenQuestion(base, id)
			return err == nil && now != nil && now.ID == q.ID
		})
		if err != nil {
			return err
		}
		no = !yes
	}
	if err := daemon.AnswerQuestion(base, id, q.ID, !no); err != nil {
		return err
	}
	word := "approved"
	if no {
		word = "refused"
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", word, printable(q.Title))
	return nil
}
