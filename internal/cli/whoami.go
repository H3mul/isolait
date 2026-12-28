package cli

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/spf13/cobra"
)

// whoamiCmd is for the agent: what is granted, and the command to give the user for what is not. Its exit status has
// three values, because a script must not take "cannot say" for "not granted".
func whoamiCmd(d deps) *cobra.Command {
	var asJSON bool
	cannot := func(cmd *cobra.Command, err error) error {
		fmt.Fprintln(cmd.ErrOrStderr(), "cannot say:", printable(err.Error()))
		return &ExitError{Code: 2}
	}
	policy := func(cmd *cobra.Command) (p agentenv.Policy, inside bool, err error) {
		if dir := os.Getenv("ISOLAIT_ENV"); dir != "" {
			p, err = agentenv.Load(dir)
			return p, true, err
		}
		if sid, _ := cmd.Flags().GetString("sid"); sid == "" {
			return p, false, errors.New("this is not inside an isolait session")
		}
		base, id, err := target(cmd, d, nil)
		if err == nil {
			p, err = daemon.AgentPolicy(base, id)
		}
		return p, false, err
	}
	print := func(cmd *cobra.Command, v any) error {
		b, err := json.MarshalIndent(v, "", " ")
		if err == nil {
			fmt.Fprintln(cmd.OutOrStdout(), string(b))
		}
		return err
	}
	c := &cobra.Command{
		Use: "whoami", Short: "Inside a session: show what is granted", Args: cobra.ArbitraryArgs,
		Long: "Shows, inside a session or in its leader prompt, what the session may do: mounted directories, ports of the host and\n" +
			"the network policy. Outside a session it says so and exits 2.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return cannot(cmd, fmt.Errorf("unknown argument %q; run 'isolait whoami --help'", args[0]))
			}
			p, _, err := policy(cmd)
			if err != nil {
				return cannot(cmd, err)
			}
			if asJSON {
				return print(cmd, p)
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			row := func(k, v string) { fmt.Fprintf(w, "%s\t%s\n", k, printable(v)) }
			row("session", p.Session+" (profile "+p.Profile+")")
			for _, m := range p.Mounts {
				row("mount", m.Path+" "+m.Mode)
				if len(m.ReadOnly) > 0 {
					row("  read-only", strings.Join(m.ReadOnly, ", "))
				}
				if len(m.Held) > 0 {
					row("  stays in the sandbox", strings.Join(m.Held, ", "))
				}
			}
			row("ports", orNone(p.Ports))
			if p.Requests {
				row("requests", "on: isolait request port|host|egress|write|mount|tool TARGET asks the user")
			} else {
				row("requests", "off: give the user the command")
			}
			row("network", "level "+p.Egress.Level)
			row("  allowed", orNone(p.Egress.Allowed))
			row("  denied", orNone(p.Egress.Denied))
			for _, t := range p.Timed {
				row("for a time", timedLine(t, time.Now()))
			}
			for _, t := range p.Tools {
				row("tool", t.Name+" ("+t.How+", "+t.State+")")
			}
			for _, f := range slices.Sorted(maps.Keys(p.Features)) {
				if p.Features[f] {
					row("feature", f)
				}
			}
			if l := p.Limits; l.Memory != "" || l.CPU != "" || l.Pids > 0 {
				row("limits", fmt.Sprintf("memory %s, cpu %s, processes %d", cmp.Or(l.Memory, "-"), cmp.Or(l.CPU, "-"), l.Pids))
			}
			w.Flush()
			fmt.Fprintln(cmd.OutOrStdout(), "ask about one thing: isolait whoami check port|host|path|tool TARGET")
			return nil
		},
	}
	check := &cobra.Command{
		Use: "check port|host|path|tool TARGET", Short: "Say whether one thing is granted, and the command that would grant it", Args: cobra.ArbitraryArgs,
		Long: "Exits 0 when TARGET is granted, 1 when it is not, and 2 when it cannot say. For what is not granted it prints the command\n" +
			"for the user, who can type it in the leader prompt or in another terminal.",
		Example: "  isolait whoami check port 3000\n  isolait whoami check host registry.npmjs.org\n  isolait whoami check path .git/config\n  isolait whoami check tool gh",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return cmd.Help()
			}
			if len(args) != 2 {
				return cannot(cmd, errors.New("give one of port, host, path or tool, and one target"))
			}
			p, inside, err := policy(cmd)
			if err != nil {
				return cannot(cmd, err)
			}
			a, err := p.Check(args[0], args[1], inside)
			if err != nil {
				return cannot(cmd, err)
			}
			terminal := ""
			if a.Fix != "" {
				terminal = "isolait " + a.Fix + " --sid " + p.Session
			}
			if asJSON {
				err = print(cmd, struct {
					agentenv.Answer
					Terminal string `json:"terminal,omitempty"` // the same command for another terminal
				}{a, terminal})
			} else {
				word := "granted"
				if !a.Granted {
					word = "not granted"
				}
				w := cmd.OutOrStdout()
				fmt.Fprintf(w, "%s: %s: %s\n", word, printable(a.Target), printable(a.Why))
				ask := a.Request != "" && inside
				if ask {
					fmt.Fprintf(w, "you can ask the user, once; say why in the chat first:\n  isolait %s\n", printable(a.Request))
					if a.Wider != "" {
						fmt.Fprintf(w, "or, to open pages that you cannot name yet, for the whole web:\n  isolait %s\n", a.Wider)
					}
				}
				switch {
				case a.Fix != "" && a.Granted:
					fmt.Fprintln(w, "the user can let the changes out with")
				case ask:
					fmt.Fprintln(w, "or the user can type")
				case a.Fix != "":
					fmt.Fprintln(w, "the user can grant it, and you cannot; give them this command:")
				case !a.Granted:
					fmt.Fprintln(w, "there is no command that would grant it")
				}
				if a.Fix != "" {
					fmt.Fprintf(w, "  in this session, after %s and a colon:  %s\n  in another terminal:  %s\n", p.Leader, printable(a.Fix), printable(terminal))
				}
			}
			if err != nil {
				return cannot(cmd, err)
			}
			if !a.Granted {
				return &ExitError{Code: 1}
			}
			return nil
		},
	}
	for _, x := range []*cobra.Command{c, check} {
		x.Flags().BoolVar(&asJSON, "json", false, "print JSON")
		x.SetFlagErrorFunc(cannot)
	}
	c.AddCommand(check)
	return c
}
