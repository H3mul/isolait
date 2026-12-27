package cli

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/keeper"
	"github.com/H3mul/isolait/internal/sandbox"
	"github.com/H3mul/isolait/internal/toolwire"
	"github.com/H3mul/isolait/internal/trust"
	"github.com/spf13/cobra"
)

// toolChangeCmd is `allow tool` or `deny tool`: another treatment for a tool that needs a secret.
func toolChangeCmd(d deps, allow bool) *cobra.Command {
	var noAsk, direct bool
	c := &cobra.Command{
		Use: "tool NAME", Short: "End the use of a tool that needs your credential, such as gh", Args: cobra.ExactArgs(1),
	}
	if allow {
		c.Use, c.Short = "tool NAME [--no-ask|--direct]", "Let the agent use a tool that needs your credential, such as gh, without the credential itself"
		c.Long = "The tool runs in a sandbox of its own, which has the credential; the agent's sandbox does not. You are asked before\n" +
			"the first use and again after a time. --no-ask leaves the question out. --direct gives the agent's sandbox the tool\n" +
			"and the credential itself. gh, kubectl and ssh are known; [secret_tool.NAME] in the global config adds others."
		c.Flags().BoolVar(&noAsk, "no-ask", false, "do not ask before the tool is used")
		c.Flags().BoolVar(&direct, "direct", false, "put the tool and your credential into the agent's sandbox: no question, no log, nothing refused")
		c.MarkFlagsMutuallyExclusive("no-ask", "direct")
	}
	c.RunE = func(cmd *cobra.Command, args []string) error {
		base, id, err := target(cmd, d, nil)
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
		res, err := config.Load(p, st.Workdir, config.Layer{}, trust.Open(p.StateDir))
		if err != nil {
			return err
		}
		tools, _, how, err := res.SecretTools()
		if err != nil {
			return err
		}
		t, ok := tools[args[0]]
		if !ok {
			return fmt.Errorf("no secret tool is called %q (there are: %s); define [secret_tool.%s] in the global config", args[0], strings.Join(slices.Sorted(maps.Keys(tools)), ", "), args[0])
		}
		switch {
		case !allow:
			how = config.ToolOff
		case noAsk:
			how = config.ToolNoAsk
		case direct:
			how = config.ToolDirect
		}
		if how == config.ToolOff && !slices.ContainsFunc(st.Tools, func(x daemon.ToolStatus) bool { return x.Name == t.Name }) {
			fmt.Fprintf(cmd.OutOrStdout(), "%s is not allowed\n", t.Name)
			return changed(cmd, d, base, id, nil, func(s *config.Saved, others config.Grants) { saveTool(s, others, t.Name, how) })
		}
		lines, err := setTool(base, id, t, how)
		for _, l := range lines {
			fmt.Fprintln(cmd.OutOrStdout(), l)
		}
		if err != nil {
			return err
		}
		return changed(cmd, d, base, id, nil, func(s *config.Saved, others config.Grants) { saveTool(s, others, t.Name, how) })
	}
	return withSave(c)
}

// setTool changes a tool in a running session and returns what the user should know.
func setTool(base, id string, t config.SecretTool, how string) ([]string, error) {
	exe, err := selfExe()
	if err != nil {
		return nil, err
	}
	if err := keeper.Start(base, id, exe); err != nil {
		return nil, err
	}
	lines, err := keeper.Set(base, id, t, how)
	for i := range lines {
		lines[i] = "warning: " + lines[i]
	}
	if err != nil {
		return lines, err
	}
	switch how {
	case config.ToolOff:
		return append(lines, t.Name+" is no longer allowed"), nil
	case config.ToolAsk:
		lines = append(lines, fmt.Sprintf("the agent can use %s; you are asked at the first use, and again after %s without use or %s", t.Name, shortTime(t.Idle), shortTime(t.Max)))
	case config.ToolNoAsk:
		lines = append(lines, fmt.Sprintf("the agent can use %s without a question", t.Name))
	case config.ToolDirect:
		lines = append(lines, fmt.Sprintf("the agent has %s and your credential for it: it can read and keep the credential, and its uses are not logged", t.Name))
	}
	if len(t.Hosts)+len(t.Allow) == 0 {
		lines = append(lines, fmt.Sprintf("warning: %s can reach no host; name its servers in egress_allow of [secret_tool.%s] in the global config", t.Name, t.Name))
	}
	return lines, nil
}

// shortTime is 15m for 15m0s.
func shortTime(d fmt.Stringer) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// startTools gives a new session the tools that its config allows. A tool that fails does not end the start.
func startTools(base, id string, tools map[string]config.SecretTool, access map[string]string, say func(string)) {
	for _, name := range slices.Sorted(maps.Keys(access)) {
		how := access[name]
		if how == config.ToolOff {
			continue
		}
		if _, err := setTool(base, id, tools[name], how); err != nil {
			say(fmt.Sprintf("warning: the tool %s is not there: %v", name, err))
			continue
		}
		if how == config.ToolDirect {
			how += ", the agent has your credential for it"
		}
		say(fmt.Sprintf("tool %s: %s", name, how))
	}
}

func approveCmd(d deps) *cobra.Command {
	var no bool
	c := &cobra.Command{
		Use: "approve TOOL|request [--no]", Short: "Answer for a tool that waits for your yes or unlock it before it is used, or answer the open question", Args: cobra.ExactArgs(1),
		Long: "`approve TOOL` answers for a tool at once. `approve request` shows the question that waits in a session without a terminal.",
		RunE: func(cmd *cobra.Command, args []string) error {
			base, id, err := target(cmd, d, nil)
			if err != nil {
				return err
			}
			if args[0] == "request" {
				return approveRequest(cmd, d, base, id, no)
			}
			if _, err := os.Stat(daemon.KeeperPath(base, id)); err != nil {
				return fmt.Errorf("%s is not allowed in session %s; `isolait allow tool %s` allows it", args[0], id, args[0])
			}
			if err := keeper.Approve(base, id, args[0], !no); err != nil {
				return err
			}
			word := "unlocked"
			if no {
				word = "locked"
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s is %s in session %s\n", args[0], word, id)
			return nil
		},
	}
	c.Flags().BoolVar(&no, "no", false, "refuse: a tool stays locked until you approve it")
	return c
}

// keeperCmd is the process on the host that asks the user and holds a session's secret tools (see keeper.Main).
func keeperCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "_tools", Short: "Ask the user and hold a session's secret tools (internal)", Hidden: true, Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			base, err := d.runtime()
			if err != nil {
				return err
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			exe, err := selfExe()
			if err != nil {
				return err
			}
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			h := keeper.Hooks{Home: home, Own: []string{p.GlobalDir, p.StateDir, base}}
			h.Changed = func() {
				if st, err := daemon.Query(base, args[0]); err == nil {
					if err := noteEnd(p, st, nil); err != nil {
						fmt.Fprintf(os.Stderr, "a granted request will not be listed when the session ends: %v\n", err)
					}
				}
			}
			h.Saved = func(kind, target string) []string { return wouldSave(p, base, args[0], savesRequest(kind, target)) }
			h.SavedMount = func(m config.Mount) []string {
				return wouldSave(p, base, args[0], func(string) saveFunc {
					return func(s *config.Saved, others config.Grants) { saveMount(s, others, m, true) }
				})
			}
			h.Mount = func(m config.Mount, same string) (daemon.MountInfo, error) {
				return addMount(cmd, p, base, args[0], m, same)
			}
			return keeper.Main(base, args[0], p.StateDir, exe, h)
		},
	}
}

// standInCmd runs in the agent's sandbox under a tool's name: it hands the command and its own input and output to the
// keeper.
func standInCmd() *cobra.Command {
	return &cobra.Command{
		Use: "_tool", Short: "Hand a command to a secret tool (internal)", Hidden: true, DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return errors.New("no tool")
			}
			sig := make(chan os.Signal, 8)
			signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGWINCH)
			wd, _ := os.Getwd()
			res, err := toolwire.Run(sandbox.StandInDir+"/.sock", toolwire.Request{Tool: args[0], Args: args[1:], Cwd: wd, Term: os.Getenv("TERM")},
				[]*os.File{os.Stdin, os.Stdout, os.Stderr}, sig, nil)
			if err != nil {
				return fmt.Errorf("%s did not run: %w", args[0], err)
			}
			if res.Text != "" {
				fmt.Fprintln(cmd.ErrOrStderr(), "isolait: "+printable(res.Text))
			}
			if res.Signal != 0 {
				res.Code = 128 + res.Signal
			}
			if res.Code != 0 {
				return &ExitError{Code: res.Code}
			}
			return nil
		},
	}
}
