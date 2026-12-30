package cli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/containers"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/keeper"
	"github.com/H3mul/isolait/internal/sandbox"
	"github.com/H3mul/isolait/internal/toolwire"
	"github.com/H3mul/isolait/internal/trust"
	"github.com/spf13/cobra"
)

// toolChangeCmd is `allow tool` or `deny tool`: another treatment for a tool that needs a secret.
func toolChangeCmd(d deps, allow bool) *cobra.Command {
	var ask, always, noAsk, direct bool
	c := &cobra.Command{
		Use: "tool NAME", Short: "End the use of a tool that needs your credential, such as gh", Args: cobra.ExactArgs(1),
	}
	if allow {
		c.Args = cobra.MinimumNArgs(1)
		c.Use, c.Short = "tool NAME ['KEY = VALUE' ...] [--ask|--ask-always|--no-ask|--direct]", "Let the agent use a tool that needs your credential, such as gh, without the credential itself"
		c.Long = "The tool runs in a sandbox of its own, which has the credential; the agent's sandbox does not. You are asked at the\n" +
			"first use in a session. --ask-always asks for each command, --no-ask leaves the question out. --direct gives the agent's\n" +
			"sandbox the tool and the credential itself. tool_rules.default in the global config says which one holds without an option.\n\n" +
			"gh, kubectl and ssh are known. KEY = VALUE defines another tool, or changes one, for every project: the keys of\n" +
			"[secret_tool.NAME] (docs/secret-tools.md). They are written to the folder tools beside the global config."
		c.Example = "  isolait allow tool gh\n  isolait allow tool kubectl 'egress_allow = [\"10.0.0.5\"]'\n" +
			"  isolait allow tool glab 'secret_env = { GITLAB_TOKEN = \"pass show work/gitlab\" }' 'egress_allow = [\"gitlab.example.com\"]'"
		c.Flags().BoolVar(&ask, "ask", false, "ask once in the session")
		c.Flags().BoolVar(&always, "ask-always", false, "ask before each command")
		c.Flags().BoolVar(&noAsk, "no-ask", false, "do not ask before the tool is used")
		c.Flags().BoolVar(&direct, "direct", false, "put the tool and your credential into the agent's sandbox: no question, no log, nothing refused")
		c.MarkFlagsMutuallyExclusive("ask", "ask-always", "no-ask", "direct")
	}
	c.RunE = func(cmd *cobra.Command, args []string) error {
		base, id, err := target(cmd, d, nil)
		if err != nil {
			return err
		}
		limit, err := limitOf(cmd)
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
		res.Config.DockerSandbox = cmp.Or(st.DockerSandbox, config.DockerPerSession)
		now := ""
		if i := slices.IndexFunc(st.Tools, func(x daemon.ToolStatus) bool { return x.Name == args[0] }); i >= 0 {
			now = st.Tools[i].How // stays when nothing else is said
			for _, l := range st.Timed {
				if l.Kind == "tool" && l.Target == args[0] {
					now = l.Was // the way for a time does not
				}
			}
			if now == config.ToolOff {
				now = ""
			}
		}
		w, err := toolWish(res, args[0], args[1:], now)
		if err != nil {
			return err
		}
		if !w.Known && w.Draft == nil {
			tools, _, _, err := res.SecretTools()
			if err != nil {
				return err
			}
			return fmt.Errorf("no secret tool is called %q (there are: %s); define it with isolait allow tool %s 'KEY = VALUE' ..., or as [secret_tool.%s] in the global config", args[0], strings.Join(slices.Sorted(maps.Keys(tools)), ", "), args[0], args[0])
		}
		t, how := w.Tool, w.How
		switch {
		case !allow:
			how = config.ToolOff
		case ask:
			how = config.ToolAsk
		case always:
			how = config.ToolAlways
		case noAsk:
			how = config.ToolNoAsk
		case direct:
			how = config.ToolDirect
		}
		if how == config.ToolOff && !slices.ContainsFunc(st.Tools, func(x daemon.ToolStatus) bool { return x.Name == t.Name }) {
			fmt.Fprintf(cmd.OutOrStdout(), "%s is not allowed\n", t.Name)
			if err := keepOff(base, id, t); err != nil {
				return err
			}
			return changed(cmd, d, base, id, nil, func(s *config.Saved, others config.Grants) { saveTool(s, others, t.Name, how) })
		}
		written := ""
		if w.Draft != nil {
			w.How = how
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			own := []string{p.GlobalDir, p.StateDir, base}
			keeps, ends, err := keeper.ToolGroups(w, home, own)
			if err == nil {
				err = keeper.Try(t, home, own)
			}
			if err == nil {
				_, err = keeper.Secret(t)
			}
			if err == nil {
				err = w.Draft.Write()
			}
			if err != nil {
				return fmt.Errorf("nothing was changed: %w", err)
			}
			st, _ := daemon.Query(base, id)
			printGroups(cmd.OutOrStdout(), keeps, ends, st.Ephemeral, limit)
			written = "the definition was written to " + printable(w.Draft.File) + ", but the tool could not be allowed: "
		}
		lines, err := setTool(base, id, t, how, limit)
		for _, l := range lines {
			fmt.Fprintln(cmd.OutOrStdout(), l)
		}
		if err != nil {
			return fmt.Errorf("%s%w", written, err)
		}
		if limit > 0 {
			sayLimits(cmd.OutOrStdout(), base, id, "tool", t.Name)
		}
		return changed(cmd, d, base, id, nil, func(s *config.Saved, others config.Grants) { saveTool(s, others, t.Name, how) })
	}
	if withSave(c); allow {
		withFor(c)
	}
	return c
}

// toolWish looks a tool up in the settings of a project, with settings for its definition or without. how is the way in
// which the session allows it now, which stays, or "".
func toolWish(res config.Result, name string, settings []string, how string) (keeper.ToolWish, error) {
	tools, _, def, err := res.SecretTools()
	if err != nil {
		return keeper.ToolWish{}, err
	}
	if err := res.ToolBroken(name); err != nil {
		return keeper.ToolWish{}, err
	}
	w := keeper.ToolWish{How: cmp.Or(how, def), Off: res.ToolOff(name)}
	if len(settings) > 0 {
		dr, err := res.DraftTool(name, settings)
		if err != nil {
			return w, keeper.Refusal(err)
		}
		if len(dr.Diff) > 0 || tools[name].Name == "" {
			w.Draft, w.Tool, w.Lines = &dr, dr.Tool, dr.Lines
			w.How = notDirect(w)
			return w, nil
		}
	}
	w.Tool, w.Known = tools[name]
	w.How = notDirect(w)
	w.Lines = res.ToolLines(name)
	return w, nil
}

// notDirect is how a tool is allowed when tool_rules.default says direct and it cannot be.
func notDirect(w keeper.ToolWish) string {
	if w.Tool.Engine != "" && w.How == config.ToolDirect {
		return config.ToolAsk
	}
	return w.How
}

// keepOff notes in a session that asks for tools that the user does not want one.
func keepOff(base, id string, t config.SecretTool) error {
	if _, err := os.Stat(daemon.KeeperPath(base, id)); err != nil {
		return nil // nobody would ask
	}
	_, err := keeper.Set(base, id, t, config.ToolOff, 0)
	return err
}

// printGroups prints the parts of a question for a command that the user typed.
func printGroups(w io.Writer, keeps *attach.Group, ends []string, throwaway bool, limit time.Duration) {
	if keeps != nil {
		fmt.Fprintf(w, "%s · %s\n", keeps.Name(), printable(keeps.Where))
		for _, l := range keeps.Lines {
			fmt.Fprintf(w, "  %s\n", printable(l))
		}
	}
	q := attach.Question{Back: !throwaway}
	if limit > 0 {
		q.For = agentenv.Span(limit)
	}
	fmt.Fprintln(w, q.EndsName())
	for _, l := range ends {
		fmt.Fprintf(w, "  %s\n", printable(l))
	}
}

// setTool changes a tool in a running session and returns what the user should know.
func setTool(base, id string, t config.SecretTool, how string, d time.Duration) ([]string, error) {
	exe, err := selfExe()
	if err != nil {
		return nil, err
	}
	if err := keeper.Start(base, id, exe); err != nil {
		return nil, err
	}
	lines, err := keeper.Set(base, id, t, how, d)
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
		again := ""
		if t.Idle > 0 {
			again = " after " + shortTime(t.Idle) + " without use"
		}
		if t.Max > 0 {
			if again != "" {
				again += " or"
			}
			again += " after " + shortTime(t.Max)
		}
		if again != "" {
			again = ", and again" + again
		}
		lines = append(lines, fmt.Sprintf("the agent can use %s; you are asked at the first use%s", t.Name, again))
	case config.ToolAlways:
		lines = append(lines, fmt.Sprintf("the agent can use %s; you are asked for each command", t.Name))
	case config.ToolNoAsk:
		lines = append(lines, fmt.Sprintf("the agent can use %s without a question", t.Name))
	case config.ToolDirect:
		lines = append(lines, fmt.Sprintf("the agent has %s and your credential for it: it can read and keep the credential, and its uses are not logged", t.Name))
	}
	if t.Engine == config.DockerOff {
		return append(lines, "warning: "+config.RootWarning), nil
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
func startTools(base, id string, tools map[string]config.SecretTool, access map[string]string, say func(string)) (missing []string) {
	for _, name := range slices.Sorted(maps.Keys(access)) {
		how := access[name]
		if how == config.ToolOff {
			continue
		}
		if _, err := setTool(base, id, tools[name], how, 0); err != nil {
			say(fmt.Sprintf("warning: the tool %s is not there: %v", name, err))
			missing = append(missing, name)
			continue
		}
		if how == config.ToolDirect {
			how += ", the agent has your credential for it"
		}
		if tools[name].Engine == config.DockerOff {
			how += ", " + config.RootWarning
		}
		say(fmt.Sprintf("tool %s: %s", name, how))
	}
	return missing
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
					if err := noteEnd(p, base, st, nil); err != nil {
						fmt.Fprintf(os.Stderr, "a granted request will not be listed when the session ends: %v\n", err)
					}
				}
			}
			h.Saved = func(kind string, targets ...string) []string {
				return wouldSave(p, base, args[0], savesRequest(kind, targets...))
			}
			if st, err := daemon.Query(base, args[0]); err == nil {
				load := func() (config.Result, error) {
					return config.Load(p, st.Workdir, config.Layer{}, trust.Open(p.StateDir))
				}
				h.Throwaway = st.Ephemeral
				if file, _, err := config.SavedPath(p.GlobalDir, st.Workdir); err == nil {
					h.SavedIn = keeper.Tilde(file, home)
				}
				h.Tool = func(name string, settings []string, how string) (keeper.ToolWish, error) {
					res, err := load()
					if err != nil {
						return keeper.ToolWish{}, err
					}
					res.Config.DockerSandbox = cmp.Or(st.DockerSandbox, config.DockerPerSession)
					w, err := toolWish(res, name, settings, how)
					if err == nil {
						w.Saved = savedDiff(p, st.Workdir, func(s *config.Saved, others config.Grants) { saveTool(s, others, name, w.How) })
					}
					return w, err
				}
				h.Known = knownTools(load)
			}
			h.SavedMount = func(m config.Mount) []string {
				return wouldSave(p, base, args[0], func(string) saveFunc {
					return func(s *config.Saved, others config.Grants) { saveMount(s, others, m, true) }
				})
			}
			h.Mount = func(m config.Mount, same, was string) (daemon.MountInfo, error) {
				a := asked(m)
				a.Same, a.Was = same, was
				return addMount(cmd, p, base, args[0], a)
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

// knownTools says which tools have a definition and which are turned off. It is asked each second, so it looks only at times.
func knownTools(load func() (config.Result, error)) func() (names, off []string) {
	var mu sync.Mutex
	var at time.Time
	var names, off []string
	return func() ([]string, []string) {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) < 10*time.Second {
			return names, slices.Clone(off)
		}
		res, err := load()
		if err != nil {
			return names, slices.Clone(off)
		}
		tools, _, _, err := res.SecretTools()
		if err != nil {
			return names, slices.Clone(off)
		}
		at, names, off = time.Now(), slices.Sorted(maps.Keys(tools)), res.ToolsOff()
		return names, slices.Clone(off)
	}
}

// engineCmd runs in the sandbox of `docker` and, for main, in gVisor (see package containers).
func engineCmd() *cobra.Command {
	return &cobra.Command{
		Use: "_engine", Short: "Run the container engine of docker (internal)", Hidden: true, DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			switch {
			case len(args) == 2 && args[0] == "run":
				mb, err := strconv.ParseUint(args[1], 10, 64)
				if err != nil {
					return err
				}
				return containers.Run(mb)
			case len(args) == 1 && args[0] == "ready":
				return containers.Ready()
			case len(args) == 1 && args[0] == "main":
				return containers.Main()
			case len(args) >= 2 && args[0] == "exec" && args[1] == "--":
				wd, _ := os.Getwd()
				code, err := containers.Exec(wd, args[2:])
				if err == nil && code != 0 {
					return &ExitError{Code: code}
				}
				return err
			}
			return errors.New("no such part of the engine")
		},
	}
}
