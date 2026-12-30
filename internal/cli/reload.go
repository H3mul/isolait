package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/keeper"
	"github.com/H3mul/isolait/internal/relay"
	"github.com/H3mul/isolait/internal/session"
	"github.com/H3mul/isolait/internal/trust"
	"github.com/spf13/cobra"
)

func reloadCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use:   "reload-config [sid]",
		Short: "Read the config files again for a running session",
		Long: "Applies leader, answer_delay, clipboard, agent_status and agent_requests to the session while its agent works, and names the\n" +
			"other keys that changed: they hold from the next start. It changes no access.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			base, id, err := target(cmd, d, args)
			if err != nil {
				return err
			}
			st, err := daemon.Query(base, id)
			if err != nil {
				return err
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			flags := config.Layer{Profile: &st.Profile} // the session keeps its profile
			ask, err := newTrustAsk(p, st.Workdir, flags)
			if err != nil {
				return err
			}
			if ask != nil && d.follow != nil { // the prompt has to close before the question can show
				f := &relay.FollowUp{Question: ask.question, Answer: func(yes, shown bool) string {
					var out strings.Builder
					if shown {
						err = ask.settle(yes)
					}
					if err == nil {
						err = reload(&out, p, base, id, flags)
					}
					if err != nil {
						fmt.Fprintln(&out, "error:", err)
					}
					return out.String()
				}}
				select {
				case d.follow <- f:
				default:
					return errors.New("a question about the config is waiting already")
				}
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "this project's .isolait/config changed: a question follows")
				return err
			}
			if ask != nil {
				if err := ask.here(cmd); errors.Is(err, relay.ErrNoAnswer) {
					fmt.Fprintln(cmd.ErrOrStderr(), "nothing was changed")
					return &ExitError{Code: 130}
				} else if err != nil {
					return err
				}
			}
			return reload(cmd.OutOrStdout(), p, base, id, flags)
		},
	}
}

// reload applies the config files as they are now, and says what it did.
func reload(w io.Writer, p config.Paths, base, id string, flags config.Layer) error {
	st, err := daemon.Query(base, id)
	if err != nil {
		return err
	}
	res, err := config.Load(p, st.Workdir, flags, trust.Open(p.StateDir))
	if err != nil {
		return err
	}
	// what else a start would refuse
	if _, _, err := res.Egress("", os.LookupEnv); err != nil {
		return err
	}
	if _, _, _, err := res.SecretTools(); err != nil {
		return err
	}
	exe, err := selfExe()
	if err != nil {
		return err
	}
	c := res.Config
	now := daemon.Live{Leader: c.Leader, AnswerDelay: c.AnswerDelay, Clipboard: c.Clipboard, Status: c.AgentStatus, Requests: c.AgentRequests}
	var kept []string
	if res.Untrusted != "" { // it can have said that they are off, and the agent can have changed it
		for _, k := range []struct {
			name string
			was  bool
			is   *bool
		}{{"clipboard", !st.NoClipboard, &now.Clipboard}, {"agent_status", !st.NoTitles, &now.Status}, {"agent_requests", st.RequestsWanted, &now.Requests}} {
			if *k.is && !k.was {
				*k.is = false
				kept = append(kept, k.name)
			}
		}
	}
	was, err := daemon.Reload(base, id, now)
	if err != nil {
		if strings.Contains(err.Error(), "unknown operation") {
			return fmt.Errorf("session %s was started by an older isolait, which cannot do this: stop it, then `isolait resume`", id)
		}
		return err
	}
	if err := keeper.Reload(base, id, exe, now.Requests); err != nil {
		fmt.Fprintf(w, "warning: the process that asks you has the old settings: %s\n", printable(err.Error()))
	}
	for _, s := range res.Warnings {
		fmt.Fprintln(w, "warning:", printable(s))
	}
	same := true
	say := func(key string, a, b any) {
		if a != b {
			same = false
			fmt.Fprintf(w, "%s: %v, was %v\n", key, b, a)
		}
	}
	say("leader", was.Leader, now.Leader)
	say("answer_delay", was.AnswerDelay, now.AnswerDelay)
	say("clipboard", was.Clipboard, now.Clipboard)
	say("agent_status", was.Status, now.Status)
	say("agent_requests", was.Requests, now.Requests)
	if len(kept) > 0 {
		same = false
		fmt.Fprintf(w, "stays off: %s, because %s is not trusted (isolait trust)\n", strings.Join(kept, ", "), printable(res.Untrusted))
	}
	then, err := readAtStart(base, id)
	if err != nil {
		fmt.Fprintln(w, "warning: it is not known what else changed since the start:", err)
		return nil
	}
	var later []string
	for k, v := range res.AtStart() {
		if then[k] != v {
			later = append(later, k)
		}
	}
	if slices.Sort(later); len(later) > 0 {
		same = false
		fmt.Fprintf(w, "changed, and holds from the next start: %s\n", strings.Join(later, ", "))
	}
	if same {
		fmt.Fprintln(w, "nothing changed")
	}
	return nil
}

func atStartFile(base, id string) string { return filepath.Join(session.Dir(base, id), "config.json") }

// writeAtStart keeps what the files said when the session started, so that a reload can tell what is different.
func writeAtStart(base, id string, res config.Result) error {
	b, err := json.Marshal(res.AtStart())
	if err != nil {
		return err
	}
	return os.WriteFile(atStartFile(base, id), b, 0o600)
}

func readAtStart(base, id string) (then map[string]string, err error) {
	b, err := os.ReadFile(atStartFile(base, id))
	if err == nil {
		err = json.Unmarshal(b, &then)
	}
	return then, err
}
