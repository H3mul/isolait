package cli

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/keeper"
	"github.com/H3mul/isolait/internal/relay"
	"github.com/H3mul/isolait/internal/sandbox"
	"github.com/H3mul/isolait/internal/toolwire"
	"github.com/spf13/cobra"
)

// requestCmd is for the agent: it asks the user for one change of the session and waits for the answer.
func requestCmd() *cobra.Command {
	var rw bool
	var forText string
	c := &cobra.Command{
		Use: "request port|host|egress|write|mount|tool TARGET", Short: "Inside a session: ask the user for a port, hosts, web access, a held folder, a file or folder of the machine, or a tool", Args: cobra.MinimumNArgs(2),
		Long:    agentenv.Requests,
		Example: "  isolait request port 3000\n  isolait request host docs.example.com\n  isolait request egress internet --for 5m\n  isolait request write dist\n  isolait request mount ~/dev/shared-lib\n  isolait request tool gh",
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
			if rw && kind != "mount" {
				return errors.New("--rw is for mount")
			}
			var limit time.Duration
			if cmd.Flags().Changed("for") {
				if limit, err = config.ParseTime(forText); err != nil {
					return fmt.Errorf("--for: %w", err)
				}
				if kind == "mount" {
					return errors.New("a mount cannot be requested for a time; ask without --for")
				}
			} else if kind == "egress" {
				limit = keeper.WebTime
			}
			if len(args) > 2 && kind != "tool" && kind != "host" {
				return errors.New("one thing at a time: only host and tool take more than one word")
			}
			if kind == "host" {
				for i := 1; i < len(args); i++ { // web addresses, as an agent has them
					if args[i], err = agentenv.HostOf(args[i]); err != nil {
						return err
					}
				}
				target = args[1]
			}
			if kind == "mount" { // where a link in here leads means nothing on the host
				if target, err = filepath.Abs(target); err != nil {
					return err
				}
			}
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
				check := map[string]string{"write": "path", "mount": "path"}[kind]
				if check == "" {
					check = kind
				}
				var a agentenv.Answer
				switch {
				case kind == "egress", kind == "host":
					var r toolwire.Result
					if a.Fix, r = keeper.Typed(p, kind, args[1:]); a.Fix == "" {
						return say(r.Code, r.Text)
					}
				default:
					a, err = p.Check(check, target, true)
				}
				if kind == "tool" && len(args) > 2 && err == nil {
					a.Fix = "allow tool " + target
					for _, s := range args[2:] {
						a.Fix += " " + agentenv.Quote(s)
					}
				}
				switch {
				case err != nil:
					return err
				case a.Granted && a.Fix == "":
					return say(0, "granted already: "+a.Why)
				case a.Fix == "":
					return say(1, "requests are off in this session, and no command would grant it: "+a.Why)
				}
				if limit > 0 {
					a.Fix += " --for " + shortTime(limit)
				}
				return say(1, "requests are off in this session. Tell the user what you need and why; they can type: isolait "+a.Fix)
			}
			sig := make(chan os.Signal, 1)
			signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
			stop := make(chan struct{})
			go func() { <-sig; close(stop) }()
			res, err := toolwire.Run(sandbox.StandInDir+"/.sock", toolwire.Request{Ask: &toolwire.Ask{Kind: kind, Target: target, RW: rw, For: limit, Settings: args[2:]}},
				[]*os.File{os.Stdin, os.Stdout, os.Stderr}, nil, stop)
			if err != nil {
				return fmt.Errorf("the user could not be asked: %w", err)
			}
			return say(res.Code, res.Text)
		},
	}
	c.Flags().BoolVar(&rw, "rw", false, "mount: ask for a writable folder")
	c.Flags().StringVar(&forText, "for", "", "ask for it for a time such as 5m or 1h; for egress 15m when it is not said")
	return c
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
	if command, ok := strings.CutPrefix(q.Title, "isolait "); ok { // here it needs the session
		q.Title = "isolait --sid " + id + " " + command
	}
	if !no {
		if d.prompt {
			return errors.New("the question is shown here when this closes")
		}
		in, _, err := terminalFiles(cmd)
		if err != nil {
			return err
		}
		yes, err := relay.AskHere(in, *q, cmp.Or(q.Guard, attach.AskGuard), func() bool {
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
	word := "allowed"
	if no {
		word = "denied"
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", word, printable(q.Title))
	return nil
}
