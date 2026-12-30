package cli

import (
	"cmp"
	"errors"
	"fmt"
	"github.com/H3mul/isolait/internal/review"
	"github.com/H3mul/isolait/internal/sandbox"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/keeper"
	"github.com/H3mul/isolait/internal/mounts"
	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/preflight"
	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/pty"
	"github.com/H3mul/isolait/internal/relay"
	"github.com/H3mul/isolait/internal/session"
	"github.com/H3mul/isolait/internal/trust"
	"github.com/spf13/cobra"
)

// deps are what the session commands need from the host; tests replace them.
type deps struct {
	paths   func() (config.Paths, error)
	runtime func() (string, error)
	follow  chan *relay.FollowUp // where a command typed there leaves a question that has to wait until the prompt closes
	prompt  bool                 // a command typed in the leader prompt: its output is gone with the session
}

func realDeps() deps { return deps{paths: config.DefaultPaths, runtime: session.RuntimeBase} }

// agentOrShell is the command a session runs: the given one, else bash, to prepare the session from.
func agentOrShell(args []string) []string {
	if len(args) == 0 {
		return []string{"bash"}
	}
	return args
}

func sessionCmds(d deps) []*cobra.Command {
	return []*cobra.Command{startCmd(d), resumeCmd(d), reloadCmd(d), attachCmd(d), execCmd(d), listCmd(d), statusCmd(d), stopCmd(d), killServerCmd(d), mountCmd(d), unmountCmd(d), allowCmd(d), denyCmd(d), daemonCmd(), spawnCmd()}
}

// target resolves the session a command acts on: a positional id, else --sid, else the most recently used.
func target(cmd *cobra.Command, d deps, args []string) (base, id string, err error) {
	return resolve(cmd, d, args, false)
}

func resolve(cmd *cobra.Command, d deps, args []string, forAttach bool) (base, id string, err error) {
	if base, err = d.runtime(); err != nil {
		return "", "", err
	}
	sid, _ := cmd.Flags().GetString("sid")
	if len(args) > 0 {
		sid = args[0]
	}
	id, err = daemon.ResolveTarget(base, sid, forAttach)
	return base, id, err
}

func daemonCmd() *cobra.Command {
	return &cobra.Command{
		Use: "daemon", Short: "Run a session daemon (internal)", Hidden: true, Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return daemon.RunFromFD() },
	}
}

// spawnCmd runs inside the session's systemd scope (see daemon.SpawnFromStdin).
func spawnCmd() *cobra.Command {
	return &cobra.Command{
		Use: "_spawn", Short: "Start a session daemon inside its resource scope (internal)", Hidden: true, Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			exe, err := selfExe()
			if err != nil {
				return err
			}
			return daemon.SpawnFromStdin(exe)
		},
	}
}

func listCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "list", Short: "List running sessions", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			base, err := d.runtime()
			if err != nil {
				return err
			}
			es, err := daemon.List(base)
			if err != nil {
				return err
			}
			for i := range es {
				if es[i].Status != nil && es[i].Status.Profile != "" {
					live, manifest := profileHomePaths(d, base, *es[i].Status)
					if rows, err := homeRowsAt(d, es[i].Status.Profile, live, manifest); err == nil {
						es[i].Home = homeWord(rows)
					} else {
						es[i].Home = "unknown"
					}
				}
			}
			if len(es) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "no sessions running")
				return nil
			}
			fmt.Fprintln(cmd.OutOrStdout(), daemon.FormatList(es))
			return nil
		},
	}
}

func statusCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "status [sid]", Short: "Show a session's state, mounts, tool roots, ports and environment names", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			base, id, err := target(cmd, d, args)
			if err != nil {
				return err
			}
			st, err := daemon.Query(base, id)
			if err != nil {
				return fmt.Errorf("session %s: %w", id, err)
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "session  %s\nstate    %s\nworkdir  %s\n", st.ID, st.State, st.Workdir)
			if st.Profile != "" {
				src := ""
				if st.ProfileSource != "" && st.ProfileSource != config.SourceFlag {
					src = " (from " + st.ProfileSource + ")"
				}
				live, manifest := profileHomePaths(d, base, st)
				if st.Ephemeral {
					src += " (ephemeral)"
				}
				fmt.Fprintf(w, "profile  %s%s\nlive     %s\n", st.Profile, src, live)
				fmt.Fprintf(w, "home vs profile  %s   (isolait profile diff %s)\n", homeStatusLine(d, st.Profile, live, manifest), st.Profile)
			}
			fmt.Fprintln(w, "mounts")
			for _, m := range st.Mounts {
				fmt.Fprintf(w, "  %-28s %s  (%s)\n", m.Path, m.Mode, m.Src)
			}
			fmt.Fprintf(w, "tool roots  %s\nports       %s\nenv         %s\n", orNone(st.Roots), orNone(intsToStrings(st.Ports)), orNone(st.EnvNames))
			if st.Egress.Learn {
				fmt.Fprintf(w, "egress      learn (internet, recording)\n")
			} else {
				fmt.Fprintf(w, "egress      %s + %d allowed, %d denied\n", st.Egress.Level, len(st.Egress.Allow), len(st.Egress.Deny))
			}
			for _, a := range st.Egress.Allow {
				fmt.Fprintf(w, "  allow     %s%s\n", a, privateMark(a))
			}
			for _, x := range st.Egress.Deny {
				fmt.Fprintf(w, "  deny      %s\n", x)
			}
			for _, c := range st.Egress.Changes {
				fmt.Fprintf(w, "  changed   %s\n", c)
			}
			refusalLines(w, st.Refusals)
			fmt.Fprintf(w, "requests    %s\n", st.Requests)
			if q, err := daemon.OpenQuestion(base, id); err == nil && q != nil {
				fmt.Fprintf(w, "  waiting   %s (isolait approve request)\n", printable(q.Title))
			}
			for _, t := range st.Timed {
				fmt.Fprintf(w, "for a time  %s\n", timedLine(t, time.Now()))
			}
			for _, t := range st.Tools {
				state := t.State
				switch t.How {
				case config.ToolNoAsk:
					state = "without a question"
				case config.ToolDirect:
					state = "in the agent's sandbox, with your credential"
				}
				fmt.Fprintf(w, "tool        %s: %s, %s\n", t.Name, t.How, state)
				if t.Note != "" {
					fmt.Fprintf(w, "  warning   %s\n", printable(t.Note))
				}
				if t.Last != "" {
					fmt.Fprintf(w, "  failed    %s\n", printable(t.Last))
				}
			}
			fmt.Fprintf(w, "limits      %s\n", limitsLine(st.Limits))
			_, denied, _ := sandbox.SeccompProgram(false) // the same build starts every session, so the count is the session's
			fmt.Fprintf(w, "seccomp     on (%d syscalls denied)\n", denied)
			if len(st.Masked) > 0 {
				fmt.Fprintf(w, "masked      %s\n", strings.Join(st.Masked, ", "))
			}
			if len(st.Guard.Guarded) > 0 {
				fmt.Fprintf(w, "read-only   %s\n", printable(strings.Join(st.Guard.Guarded, ", ")))
			}
			if len(st.Guard.Held) > 0 {
				fmt.Fprintf(w, "held        %s\n", printable(strings.Join(st.Guard.Held, ", ")))
			}
			if len(st.Guard.Opened) > 0 {
				fmt.Fprintf(w, "opened      %s\n", printable(strings.Join(st.Guard.Opened, ", ")))
			}
			for _, p := range st.Guard.Missing {
				fmt.Fprintf(w, "warning  %s was guarded and is not now: it was removed on the host\n", printable(p))
			}
			if p, err := d.paths(); err == nil {
				for _, m := range st.Mounts {
					if l := reviewSummary(p, m.Src); m.Mode == "rw" && l != "" {
						fmt.Fprintf(w, "review      %s: %s\n", m.Path, l)
					}
				}
			}
			for _, l := range st.Links {
				fmt.Fprintf(w, "links       %s\n", l)
			}
			for _, warn := range st.Warnings {
				fmt.Fprintf(w, "warning  %s\n", printable(warn))
			}
			return nil
		},
	}
}

func stopCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "stop [sid]", Short: "Stop a session and release everything it holds", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			base, id, err := target(cmd, d, args)
			if err != nil {
				return err
			}
			unsaved := d.unsavedOf(base, id)
			err = daemon.Stop(base, id)
			if err == nil {
				fmt.Fprintf(cmd.OutOrStdout(), "stopped %s\n", id)
			}
			printLines(cmd.ErrOrStderr(), unsaved) // also after an error: a session that did not answer was killed
			if err != nil {
				return err
			}
			return nil
		},
	}
}

func killServerCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "kill-server", Short: "Stop every session", Args: cobra.NoArgs,
		Long: "Stops all running sessions and sweeps stale ones, printing each id stopped. With no session running it prints\n" +
			"\"no sessions running\" and succeeds; it fails only if a session could not be stopped.",
		RunE: func(cmd *cobra.Command, args []string) error {
			base, err := d.runtime()
			if err != nil {
				return err
			}
			unsaved := map[string][]string{}
			es, _ := daemon.List(base)
			for _, e := range es {
				unsaved[e.ID] = d.unsavedOf(base, e.ID)
			}
			stopped, errs := daemon.StopAll(base)
			for _, id := range stopped {
				fmt.Fprintf(cmd.OutOrStdout(), "stopped %s\n", id)
			}
			for _, e := range es {
				printLines(cmd.ErrOrStderr(), unsaved[e.ID])
			}
			if len(stopped) == 0 && len(errs) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "no sessions running")
			}
			return errors.Join(errs...)
		},
	}
}

// startOptions is what `isolait start` was told, or what `isolait resume` knows about the session.
type startOptions struct {
	args                                     []string
	flags                                    config.Layer
	ro, detached, ephemeral, noReview, learn bool
	record                                   string
	resume                                   *ended
}

// runStart starts a session in the present directory.
func runStart(cmd *cobra.Command, d deps, o startOptions) error {
	stderr := cmd.ErrOrStderr()
	args, ro, ephemeral := o.args, o.ro, o.ephemeral
	wd, err := os.Getwd()
	if err != nil {
		return err
	}
	p, err := d.paths()
	if err != nil {
		return err
	}
	base, err := d.runtime()
	if err != nil {
		return err
	}
	if o.resume == nil {
		printLines(stderr, oldUnsaved(p, base, wd))
	}
	dropOldRecords(p, base)
	if !o.detached {
		ask, err := newTrustAsk(p, wd, o.flags)
		if err == nil && ask != nil {
			err = ask.here(cmd)
		}
		if errors.Is(err, relay.ErrNoAnswer) {
			return nothingStarted(cmd)
		}
		if err != nil {
			return err
		}
	}
	res, err := config.Load(p, wd, o.flags, trust.Open(p.StateDir))
	if err != nil {
		return err
	}
	eg, notices, err := res.Egress(filepath.Base(args[0]), os.LookupEnv)
	if err != nil {
		return err
	}
	tools, access, _, err := res.SecretTools()
	if err != nil {
		return err
	}
	if o.learn {
		record := ""
		if o.record != "" {
			if record, err = filepath.Abs(o.record); err != nil {
				return err
			}
		}
		eg = res.Learn(eg, record)
	}
	keep := changes{Workdir: wd, Program: filepath.Base(args[0]), Flags: o.flags, RO: ro, Throwaway: ephemeral}
	if o.learn {
		keep.Flags.Egress = nil // the level of a recording is not one to come back to
	}
	var back opened // the settings of a resumed session
	if o.resume != nil {
		now := openedBy(res.Config, eg, access, wd)
		now.RO = ro
		back = again(o.resume.Start, o.resume.End, now)
		ro = back.RO // --ro is that of the first start; the mount can have changed since
		if eg.Level != back.Level {
			eg.Level, eg.LevelFrom = back.Level, "the session"
		}
		eg.Allow, eg.Deny, access = back.Allow, back.Deny, back.Tools
		res.Config.Ports, res.Config.Mounts = back.Ports, back.Mounts
	}
	res.Config.Egress = eg
	if err := preflight.Run(preflight.System()); err != nil {
		return err
	}
	for _, w := range res.Warnings {
		fmt.Fprintln(cmd.ErrOrStderr(), "warning:", printable(w))
	}
	line := profileLine(res)
	if ephemeral {
		line += " (ephemeral)"
	}
	fmt.Fprintln(cmd.ErrOrStderr(), line)
	if res.PolicyFile != "" {
		fmt.Fprintln(cmd.ErrOrStderr(), "workspace policy "+res.PolicyFile)
	}
	if res.Saved != nil {
		fmt.Fprintln(stderr, "saved for this project:", printable(strings.Join(res.Saved.Lines(), "; ")), "(isolait workspace saved)")
	}
	for _, l := range egressLines(res.Config.Egress, notices) {
		fmt.Fprintln(cmd.ErrOrStderr(), l)
	}
	if res.Config.Hints && !ephemeral { // an ephemeral home is always made from the declared part: nothing to remind
		if h, err := profileHint(p, res.Profile); err == nil && h != "" {
			fmt.Fprintln(cmd.ErrOrStderr(), h) // before the agent starts: never inside its terminal
		}
	}
	if err := checkWorkdir(wd, p, base); err != nil {
		return err
	}
	if !ephemeral { // an ephemeral session leaves the profile alone
		if err := profile.Ensure(p.GlobalDir, p.StateDir, res.Profile); err != nil {
			return err
		}
	}
	exe, err := selfExe()
	if err != nil {
		return err
	}
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return err
	}
	u, err := user.Current()
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	in, isFile := cmd.InOrStdin().(*os.File)
	attached := !o.detached && isFile && pty.IsTerminal(int(in.Fd()))
	var id string
	if o.resume != nil {
		id = o.resume.id
		o.resume.command, o.resume.profile = filepath.Base(args[0]), res.Profile
		if err := showOverrides(cmd, p, wd, res.Config, back, *o.resume, attached); err != nil {
			return err
		}
		if err := session.CreateAs(base, id); errors.Is(err, os.ErrExist) {
			return fmt.Errorf("session %s is running or starting; use `isolait attach %s`", id, id)
		} else if err != nil {
			return err
		}
	} else if id, err = session.Create(base, wd, func(id string) bool { return hasRecord(p, id) }); err != nil {
		return err
	}
	spec := daemon.Spec{Detached: !attached, Term: os.Getenv("TERM"),
		ID: id, RuntimeBase: base, GlobalDir: p.GlobalDir, StateDir: p.StateDir, Profile: res.Profile, ProfileSource: res.ProfileSource, Ephemeral: ephemeral, Workdir: wd, Name: mounts.NameFor(wd), RO: ro,
		Agent: args, HostEnv: os.Environ(), EnvNames: res.Config.Env, InheritEnv: res.Config.InheritEnv, AllowSensitiveLink: res.Config.AllowSensitiveLink,
		InheritPath: res.Config.InheritPath, Tools: res.Config.Tools, AllowUserns: res.Config.AllowUserns, DockerSandbox: res.Config.DockerSandbox,
		HostHome: home, HostPath: os.Getenv("PATH"), User: u.Username, UID: os.Getuid(), GID: os.Getgid(), InitExe: exe, Bwrap: bwrap,
		Limits: daemon.Limits{Pids: res.Config.Limits.Pids, Memory: res.Config.Limits.Memory, CPU: res.Config.Limits.CPU, Required: res.Config.Limits.Required},
	}
	if sd, err := exec.LookPath("systemd-run"); err == nil {
		spec.SystemdRun = sd
	}
	spec.Leader, spec.NoAgentNotes, spec.Requests, spec.NoClipboard, spec.NoTitles = res.Config.Leader, !res.Config.AgentNotes, res.Config.AgentRequests, !res.Config.Clipboard, !res.Config.AgentStatus
	spec.AnswerDelay = res.Config.AnswerDelay
	spec.GuardFiles, spec.GuardOpen = res.Config.GuardFiles, res.Config.GuardOpen
	if git, err := exec.LookPath("git"); err == nil {
		spec.Git = git
	}
	spec.Egress = res.Config.Egress
	if !ro {
		note := recordProject(p, wd, spec.GuardFiles, spec.Egress, o.noReview, func(s string) { fmt.Fprintln(cmd.ErrOrStderr(), s) })
		if note != "" {
			fmt.Fprintln(cmd.ErrOrStderr(), "review:", review.Printable(note))
		}
	}
	if !ro {
		saveSnapshot(p, wd, res.Config, func(s string) { fmt.Fprintln(cmd.ErrOrStderr(), printable(s)) })
		var notes []string
		spec.Hold, notes = holdFolders(p, wd, spec.GuardFiles)
		for _, n := range notes {
			fmt.Fprintln(cmd.ErrOrStderr(), "warning:", printable(n))
		}
	}
	if o.resume != nil {
		changedIn(o.resume.changes, back, mounts.NameFor(wd), &spec.Hold)
	}
	if err := writeAtStart(base, id, res); err != nil {
		session.Remove(base, id)
		return err
	}
	if err := daemon.Launch(spec, exe); err != nil {
		session.Remove(base, id)
		return err
	}
	st, err := daemon.Query(base, id)
	if err == nil {
		for _, w := range st.Warnings {
			fmt.Fprintln(cmd.ErrOrStderr(), "warning:", printable(w))
		}
	}
	if err == nil && len(st.Guard.Held) > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "held in the sandbox, not on the host: %s (isolait allow write DIR lets one out)\n", printable(strings.Join(st.Guard.Held, ", ")))
	}
	for _, m := range res.Config.Mounts {
		if _, err := addMount(cmd, p, base, id, asked(m), func(name string, h *daemon.Hold) {
			if o.resume != nil {
				changedIn(o.resume.changes, back, name, h)
			}
		}); err != nil {
			fmt.Fprintf(stderr, "warning: %s is not mounted: %s\n", printable(m.Path), printable(err.Error()))
		}
	}
	for _, r := range config.PortList(res.Config.Ports) {
		if _, err := daemon.AllowPorts(base, id, fmt.Sprint(r)); err != nil {
			fmt.Fprintf(stderr, "warning: port %v is not open: %s\n", r, printable(err.Error()))
		}
	}
	// before anything can change the session; what the tools are is known when they have started
	noted := false
	if st, err := daemon.Query(base, id); err == nil {
		keep.End = openedNow(st)
		for name, how := range access {
			if how != config.ToolOff {
				keep.End.Tools[name] = how
			}
		}
		keep.End.Guard = back.Guard
		keep.Start = keep.End
		if o.resume != nil {
			keep.Start = undo(o.resume.changes, keep.End)
			keeper.LogResume(p.StateDir, id, wd)
		}
		if err := noteStart(p, id, keep); err != nil {
			fmt.Fprintf(stderr, "warning: this session cannot be resumed, and changes that are not saved will not be listed when it ends: %v\n", err)
		}
		noted = err == nil
	}
	if spec.Requests {
		if err := keeper.Start(base, id, exe); err != nil {
			fmt.Fprintf(stderr, "warning: the agent cannot ask you for changes: %s\n", printable(err.Error()))
		}
	}
	missing := startTools(base, id, tools, access, func(s string) { fmt.Fprintln(cmd.ErrOrStderr(), printable(s)) })
	if st, err := daemon.Query(base, id); err == nil && noted && len(missing) > 0 {
		noteEnd(p, base, st, func(c *changes) { // one that did not start was not turned off by the user
			for _, n := range missing {
				if how := c.End.Tools[n]; how == "" {
					delete(c.Start.Tools, n)
				}
			}
		})
	}
	if attached {
		return attachTo(cmd, d, base, id, attach.HelloMsg{Mode: attach.ModeAgent})
	}
	// detached: the agent is already running; one that fails at once ends the session and fails the start
	up, err := daemon.WaitStartup(base, id)
	if err != nil {
		return fmt.Errorf("session %s: %w", id, err)
	}
	if up.Exited {
		daemon.WaitGone(base, id)
		if up.Tail != "" {
			fmt.Fprintln(cmd.ErrOrStderr(), strings.TrimRight(up.Tail, "\n"))
		}
		code := up.Code
		if up.Signal != 0 {
			code = 128 + up.Signal
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "the agent exited at start with status %d; no session was left\n", code)
		if code == 0 {
			code = 1
		}
		if o.resume == nil {
			dropRecord(p, wd, id)
		}
		return &ExitError{Code: code}
	}
	fmt.Fprintf(cmd.OutOrStdout(), "started %s (detached)\n", id)
	return nil
}

func startCmd(d deps) *cobra.Command {
	var ro, inheritEnv, inheritPath, allowUserns, detached, ephemeral, noReview bool
	var envNames, egressAllow, egressDeny, egressProviders []string
	var egressLevel, egressRecord, profileName string
	cmd := &cobra.Command{
		Use:   "start [flags] [agent [args...]]",
		Short: "Start a sandboxed session in the current directory",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			flags := config.Layer{Env: envNames}
			if cmd.Flags().Changed("profile") {
				flags.Profile = &profileName
			}
			if cmd.Flags().Changed("inherit-env") {
				flags.InheritEnv = &inheritEnv
			}
			if cmd.Flags().Changed("inherit-path") {
				flags.InheritPath = &inheritPath
			}
			if cmd.Flags().Changed("allow-userns") {
				flags.AllowUserns = &allowUserns
			}
			learn := egressLevel == "learn" // flag-only: runs at level internet with the recording on
			if learn {
				egressLevel = string(netd.LevelInternet)
			}
			if egressRecord != "" && !learn {
				return fmt.Errorf("--egress-record needs --egress learn")
			}
			if cmd.Flags().Changed("egress") {
				flags.Egress = &egressLevel
			}
			flags.EgressAllow, flags.EgressDeny, flags.EgressProviders = egressAllow, egressDeny, egressProviders
			o := startOptions{args: agentOrShell(args), flags: flags, ro: ro, detached: detached, ephemeral: ephemeral, noReview: noReview, learn: learn, record: egressRecord}
			return runStart(cmd, d, o)
		},
	}
	cmd.Flags().SetInterspersed(false) // flags belong to isolait only until the agent command starts
	cmd.Flags().BoolVarP(&detached, "detach", "d", false, "start the session without attaching to it")
	cmd.Flags().BoolVar(&ro, "ro", false, "mount the starting directory read-only")
	cmd.Flags().StringArrayVar(&envNames, "env", nil, "forward this host environment variable into the sandbox (repeatable)")
	cmd.Flags().StringArrayVar(&egressProviders, "egress-provider", nil, "select an egress provider by name (repeatable; see isolait egress providers)")
	cmd.Flags().StringVar(&egressRecord, "egress-record", "", "with --egress learn: also write the recording to this file when the session ends (0600)")
	cmd.Flags().BoolVar(&inheritEnv, "inherit-env", false, "forward the whole host environment (agent sockets are still withheld)")
	cmd.Flags().BoolVar(&inheritPath, "inherit-path", false, "also expose host PATH directories under /usr/local, /opt and your home")
	cmd.Flags().BoolVar(&allowUserns, "allow-userns", false, "allow nested user namespaces in the sandbox (weakens isolation)")
	cmd.Flags().BoolVar(&noReview, "no-review", false, "do not record the project before its first session; until `isolait review --done`, everything in it then counts as not reviewed")
	cmd.Flags().BoolVar(&ephemeral, "ephemeral", false, "run in a throwaway home seeded from the profile's declared part, removed when the session ends")
	cmd.Flags().StringVar(&profileName, "profile", profile.Default, "home profile to run in (created with `isolait profile create`; default: default)")
	cmd.Flags().StringVar(&egressLevel, "egress", "", "network level: tool, safe, internet or lan (default: tool; see docs/config.md)")
	cmd.Flags().StringArrayVar(&egressAllow, "egress-allow", nil, "allow a host name, address or CIDR range for this session (repeatable)")
	cmd.Flags().StringArrayVar(&egressDeny, "egress-deny", nil, "deny a host name, address or CIDR range for this session (repeatable; wins over every allow)")
	return cmd
}

// profileLine is the start line naming the profile; the source is shown unless the flag chose it.
func profileLine(r config.Result) string {
	if r.ProfileSource == config.SourceFlag {
		return "profile " + r.Profile
	}
	return fmt.Sprintf("profile %s (from %s)", r.Profile, r.ProfileSource)
}

// refusalLines prints the most recent refusals with the command that would allow each, when there is one.
func refusalLines(w io.Writer, rs []netd.Refusal) {
	for _, r := range rs {
		fix := ""
		if r.Suggest != "" {
			fix = " -> " + r.Suggest
			if entry, ok := strings.CutPrefix(r.Suggest, "isolait allow egress cidr:"); ok && privateMark(entry) != "" {
				fix += " (this session only; to keep it for this project: isolait workspace edit)"
			}
		}
		fmt.Fprintf(w, "egress denied  %s x%d (%s)%s\n", r.What, r.Count, r.Reason, fix)
	}
}

// egressLine is the start line that states the effective egress policy. With a level that reaches nothing unless an
// entry names it, the line says the sandbox has no network and how to give it one.
func egressLine(e config.EgressConfig) string {
	if (e.Level == string(netd.LevelTool) || e.Level == string(netd.LevelSafe)) && len(e.Allow) == 0 && len(e.Names) == 0 {
		return fmt.Sprintf("egress: %s with no endpoints: the sandbox has no network (select a provider with --egress-provider NAME, or use --egress safe; --egress internet opens every public address)", e.Level)
	}
	return fmt.Sprintf("egress: %s + %d allowed, %d denied", e.Level, len(e.Allow), len(e.Deny))
}

// entryNotes says what single entries do beyond the counts of the policy line: the private addresses they open, the
// allow entries that open less than they seem to, and denied names where a name is no barrier.
func entryNotes(e config.EgressConfig) []string {
	var lines, private []string
	host := netd.HostAddresses()
	for _, a := range e.Allow {
		r, err := netd.ParseRule(a)
		if err != nil {
			continue // refused before a start gets here
		}
		if n := r.AllowNote(host); n != "" {
			lines = append(lines, fmt.Sprintf("warning: egress_allow %s %s", a, n))
		} else if r.Private() {
			private = append(private, a)
		}
	}
	if len(private) > 0 {
		lines = append([]string{"egress: private addresses open: " + strings.Join(private, ", ")}, lines...)
	}
	if e.Level == string(netd.LevelInternet) || e.Level == string(netd.LevelLan) {
		for _, x := range e.Deny {
			if r, err := netd.ParseRule(x); err == nil && r.IsName() {
				return append(lines, fmt.Sprintf("egress: a denied name stops only its lookup at %s, not a connection to its address; use --egress tool or safe to block a host", e.Level))
			}
		}
	}
	return lines
}

// privateMark labels a private allow entry in status.
func privateMark(entry string) string {
	if r, err := netd.ParseRule(entry); err == nil && r.Private() && r.AllowNote(nil) == "" {
		return " (private)"
	}
	return ""
}

// egressLines is the egress part of the start output: the policy line, one line per selected provider with the
// sources that selected it, then the notices (introspected base URLs and what was refused from them).
func egressLines(e config.EgressConfig, notices []string) []string {
	lines := []string{egressLine(e)}
	if e.Learn {
		lines[0] = "egress: learn (internet, recording): nothing is refused; the names and connects of this session are kept in memory only"
		if e.Record != "" {
			lines[0] += " and written to " + e.Record + " at its end"
		}
	}
	lines = append(lines, entryNotes(e)...)
	for _, p := range e.Providers {
		lines = append(lines, fmt.Sprintf("egress: provider %s (from %s)", p.Name, strings.Join(p.From, "; ")))
	}
	return append(lines, notices...)
}

// checkWorkdir refuses starting directories that contain or sit inside isolait's own directories, or that are
// the whole filesystem or home directory. It is a string-based guard until the mount deny list (task 6.1,
// by device and inode) replaces it.
func checkWorkdir(wd string, p config.Paths, runtimeBase string) error {
	home, _ := os.UserHomeDir()
	real, err := filepath.EvalSymlinks(wd)
	if err != nil {
		return err
	}
	if real == "/" || (home != "" && real == home) {
		return fmt.Errorf("refusing to start in %s: it contains everything the sandbox exists to keep away from the agent", real)
	}
	for _, dir := range []string{p.GlobalDir, p.StateDir, runtimeBase} {
		if r, err := filepath.EvalSymlinks(dir); err == nil {
			dir = r
		}
		if related(real, dir) {
			return fmt.Errorf("refusing to start in %s: it contains or is inside isolait's own directory %s", real, dir)
		}
	}
	return nil
}

func related(a, b string) bool {
	in := func(p, dir string) bool { return p == dir || strings.HasPrefix(p, strings.TrimRight(dir, "/")+"/") }
	return in(a, b) || in(b, a)
}

func selfExe() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

func intsToStrings(n []int) []string {
	var s []string
	for _, v := range n {
		s = append(s, fmt.Sprint(v))
	}
	return s
}

func limitsLine(l daemon.LimitsStatus) string {
	if !l.Available {
		return "unavailable (" + strings.TrimPrefix(l.Reason, "unavailable: ") + ")"
	}
	max := func(n int64) string {
		if n == 0 {
			return "no limit"
		}
		return fmt.Sprint(n)
	}
	mem := fmt.Sprintf("%s used", humanBytes(l.MemoryCurrent))
	if l.MemoryMax > 0 {
		mem += " of " + humanBytes(l.MemoryMax)
	}
	return fmt.Sprintf("processes %d of %s, memory %s", l.PidsCurrent, max(l.PidsMax), mem)
}

func humanBytes(n uint64) string {
	const k = 1024
	switch {
	case n >= k*k*k:
		return fmt.Sprintf("%.1fG", float64(n)/(k*k*k))
	case n >= k*k:
		return fmt.Sprintf("%.0fM", float64(n)/(k*k))
	case n >= k:
		return fmt.Sprintf("%.0fK", float64(n)/k)
	}
	return fmt.Sprintf("%dB", n)
}

func mountCmd(d deps) *cobra.Command {
	var ro, rw bool
	var as string
	cmd := &cobra.Command{
		Use: "mount [--ro|--rw] [--as name] <dir|file>", Short: "Mount a host directory, or one file, into the running session at /workspaces/<name>, or change how it is mounted", Args: cobra.ExactArgs(1),
		Long: "Mounts a directory at /workspaces/<name>, writable unless --ro is given, or a single file, always read-only.\n\n" +
			"For a directory that is mounted already, --ro or --rw changes the mount; without them it stays as it is. It becomes\n" +
			"read-only only when no program in the sandbox uses it. A program that replaces a mounted file on the host, as many\n" +
			"editors do, leaves the session with the old one: mount it again to get the new one.",
		RunE: func(cmd *cobra.Command, args []string) error {
			base, id, err := target(cmd, d, nil)
			if err != nil {
				return err
			}
			st, err := daemon.Query(base, id)
			if err != nil {
				return err
			}
			src, err := filepath.Abs(keeper.OnMachine(st.Mounts, args[0]))
			if err != nil {
				return err
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			if fi, err := os.Stat(src); err == nil && !fi.IsDir() && rw {
				return errors.New("a single file is mounted read-only; mount its directory to write to it")
			}
			ask := daemon.MountAsk{Src: src, As: as}
			if ro {
				ask.Mode = "ro"
			} else if rw {
				ask.Mode = "rw"
			}
			mi, err := daemon.LookMount(base, id, ask)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if mi.Already {
				fmt.Fprintf(w, "%s is mounted at %s (%s) already in session %s\n", mi.Src, mi.Path, mi.Mode, id)
			} else {
				ask.Mode, ask.Was = mi.Mode, mi.Was
				if mi, err = addMount(cmd, p, base, id, ask); err != nil {
					return err
				}
				switch {
				case mi.Was == "":
					fmt.Fprintf(w, "mounted %s at %s (%s) in session %s\n", mi.Src, mi.Path, mi.Mode, id)
				case mi.Was == mi.Mode:
					fmt.Fprintf(w, "%s shows the present %s now (%s) in session %s\n", mi.Path, mi.Src, mi.Mode, id)
				default:
					fmt.Fprintf(w, "%s is %s now in session %s (%s)\n", mi.Path, map[string]string{"ro": "read-only", "rw": "writable"}[mi.Mode], id, mi.Src)
				}
			}
			var late, refused error
			if mi.Late != "" {
				late = fmt.Errorf("%s began to use %s while it was changed and can still write to it: end it", printable(mi.Late), mi.Path)
			}
			if save, _ := cmd.Flags().GetBool("save"); save && mi.Path == rootOf(st.Workdir) {
				cmd.Flags().Set("save", "false")
				refused = errors.New("the change holds for this session, but no setting says how the session's own directory is mounted: start with or without --ro")
			}
			m := config.Mount{Path: mi.Src, RO: mi.Mode == "ro", As: as}
			if n := filepath.Base(mi.Path); as == "" && n != mounts.NameFor(mi.Src) {
				m.As = n
			}
			return errors.Join(late, refused, changed(cmd, d, base, id, nil, func(s *config.Saved, others config.Grants) { saveMount(s, others, m, true) }))
		},
	}
	cmd.Flags().BoolVar(&ro, "ro", false, "mount read-only")
	cmd.Flags().BoolVar(&rw, "rw", false, "mount writable (the default for a new directory)")
	cmd.MarkFlagsMutuallyExclusive("ro", "rw")
	cmd.Flags().StringVar(&as, "as", "", "name under /workspaces (default: the name of the directory or file)")
	return withSave(cmd)
}

// rootOf is where the sandbox has the session's own directory.
func rootOf(workdir string) string { return "/workspaces/" + mounts.NameFor(workdir) }

// addMount adds a directory to a running session or changes its mount to a mode that a names. One that becomes writable gets a
// record for review, a snapshot and held folders of its own.
func addMount(cmd *cobra.Command, p config.Paths, base, id string, a daemon.MountAsk, more ...func(name string, h *daemon.Hold)) (daemon.MountInfo, error) {
	fi, err := os.Stat(a.Src)
	if err != nil {
		return daemon.MountInfo{}, err
	}
	if !fi.IsDir() {
		a.Mode = "ro"
	}
	if a.Mode != "ro" {
		st, err := daemon.Query(base, id)
		if err != nil {
			return daemon.MountInfo{}, err
		}
		egress := config.EgressConfig{Level: st.Egress.Level, Allow: st.Egress.Allow}
		files := guardFiles(p, st.Workdir)
		if note := recordProject(p, a.Src, files, egress, false, func(s string) { fmt.Fprintln(cmd.ErrOrStderr(), s) }); note != "" {
			fmt.Fprintln(cmd.ErrOrStderr(), "review:", review.Printable(note))
		}
		saveSnapshot(p, a.Src, snapshotSettings(p, a.Src), func(s string) { fmt.Fprintln(cmd.ErrOrStderr(), printable(s)) })
		var notes []string
		a.Hold, notes = holdFolders(p, a.Src, files)
		for _, n := range notes {
			fmt.Fprintln(cmd.ErrOrStderr(), "warning:", printable(n))
		}
	}
	for _, f := range more {
		f(cmp.Or(a.As, mounts.NameFor(a.Src)), &a.Hold)
	}
	mi, err := daemon.Mount(base, id, a)
	for _, n := range mi.Notes {
		fmt.Fprintln(cmd.ErrOrStderr(), "warning:", printable(n))
	}
	return mi, err
}

// asked is m as a new mount.
func asked(m config.Mount) daemon.MountAsk {
	return daemon.MountAsk{Src: m.Path, As: m.As, Mode: map[bool]string{true: "ro", false: "rw"}[m.RO]}
}

func unmountCmd(d deps) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use: "unmount [--force] <name>", Short: "Remove a mount from the running session", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			base, id, err := target(cmd, d, nil)
			if err != nil {
				return err
			}
			name := strings.TrimPrefix(args[0], "/workspaces/")
			st, err := daemon.Query(base, id) // its directory on the host is not known afterwards
			if err != nil {
				return err
			}
			if err := daemon.RemoveMount(base, id, name, force); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "unmounted %s\n", name)
			return changed(cmd, d, base, id, nil, func(s *config.Saved, others config.Grants) {
				for _, m := range st.Mounts {
					if m.Path == "/workspaces/"+name {
						saveMount(s, others, config.Mount{Path: m.Src}, false)
					}
				}
			})
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "detach even if processes still use it (they may keep stale handles)")
	return withSave(cmd)
}

func allowCmd(d deps) *cobra.Command {
	cmd := &cobra.Command{Use: "allow", Short: "Grant the running session access to something on the host"}
	cmd.AddCommand(egressChangeCmd(d, "allow"), writeCmd(d, true), toolChangeCmd(d, true))
	cmd.AddCommand(withFor(withSave(&cobra.Command{
		Use: "port <port|range>", Short: "Forward sandbox 127.0.0.1:<port> to the host's 127.0.0.1:<port> (TCP)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			base, id, err := target(cmd, d, nil)
			if err != nil {
				return err
			}
			limit, err := limitOf(cmd)
			if err != nil {
				return err
			}
			r, err := daemon.AllowPortsFor(base, id, args[0], limit)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if len(r.Changed) == 0 {
				fmt.Fprintf(w, "%s is already open\n", args[0])
			} else {
				fmt.Fprintf(w, "opened %s in session %s: sandbox 127.0.0.1 -> host 127.0.0.1 (TCP); open ports: %s\n", portList(r.Changed), id, orNone(intsToStrings(r.Open)))
			}
			fmt.Fprintln(w, "note: the host service cannot tell the sandbox's connections from your own local ones")
			if limit > 0 {
				ports, _ := netd.ParsePorts(args[0])
				var all []string
				for _, p := range ports {
					all = append(all, fmt.Sprint(p))
				}
				sayLimits(w, base, id, "port", all...)
			}
			return changed(cmd, d, base, id, nil, savesPorts(args[0], true))
		},
	})))
	return cmd
}

// writeCmd is `allow write` or `deny write`: one path of the workspace guard.
func writeCmd(d deps, allow bool) *cobra.Command {
	var yes, force bool
	c := &cobra.Command{Use: "write <path>", Short: "Make one guarded file or directory writable for this session, or let a held folder out to the host", Args: cobra.ExactArgs(1),
		Long: "Some files in a project are read-only in the sandbox because your own tools run or obey them outside it: git hooks\n" +
			"and settings, editor tasks, agent settings (`isolait status` lists them). <path> is one of them, as the sandbox\n" +
			"sees it or relative to the starting directory.\n\n" +
			"Folders that git ignores (build output, dependencies) are held: what the agent writes there stays in the sandbox.\n" +
			"With such a folder as <path>, the command shows what the agent added, replaced and deleted, asks, copies it to the\n" +
			"host, and from then on the folder is the host's own.\n\n" +
			"To keep a path or folder open for a project: --save, or guard_open in `isolait workspace edit`."}
	if !allow {
		c.Short = "Make a file or directory read-only for this session, or guard or hold an opened one again"
		c.Long = "<path> must exist; it is a path as the sandbox sees it or relative to the starting directory. A program that has\n" +
			"the file open already can still write to it. To guard a path in every session: --save, or guard_files in the configuration."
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
		w := cmd.OutOrStdout()
		before, err := daemon.Query(base, id)
		if err != nil {
			return err
		}
		c, err := daemon.SetWriteFor(base, id, allow, args[0], "", force, limit)
		if err == nil && c.Ask != nil {
			a := c.Ask
			home, _ := os.UserHomeDir()
			keeps, ends := keeper.WriteGroups(keeper.HostPath(before.Mounts, c.Path, home), a.Added, a.Replaced, a.Deleted)
			printGroups(w, keeps, ends, before.Ephemeral, limit)
			for _, x := range a.Sample {
				fmt.Fprintf(w, "  %s\n", printable(x))
			}
			if n := a.Added + a.Replaced + a.Deleted - len(a.Sample); n > 0 {
				fmt.Fprintf(w, "  and %d more\n", n)
			}
			if a.Skipped > 0 {
				fmt.Fprintf(w, "%d pipes, sockets or devices are not copied\n", a.Skipped)
			}
			if !yes {
				if yes, err = ask(cmd, "allow this?"); err != nil {
					return err
				}
			}
			if !yes {
				return errors.New("nothing was copied; the folder is still held")
			}
			if c, err = daemon.SetWriteFor(base, id, allow, args[0], a.ID, force, limit); err == nil && c.Ask != nil {
				return errors.New("the folder changed since it was shown; nothing was copied: run the command again")
			}
		}
		if err != nil {
			return errors.New(printable(err.Error()))
		}
		p := printable(c.Path)
		switch {
		case c.Already && allow:
			fmt.Fprintf(w, "%s is writable already in session %s\n", p, id)
		case c.Already && c.Held:
			fmt.Fprintf(w, "%s is held already in session %s\n", p, id)
		case c.Already:
			fmt.Fprintf(w, "%s is read-only already in session %s\n", p, id)
		case !allow && c.Held:
			fmt.Fprintf(w, "%s is held in session %s: what is written there stays in the sandbox\n", p, id)
		case !allow:
			fmt.Fprintf(w, "%s is read-only in session %s\n", p, id)
		case c.Held:
			fmt.Fprintf(w, "%s is the host's own folder now in session %s; hold it again with: isolait deny write %s\n", p, id, printable(args[0]))
		default:
			fmt.Fprintf(w, "%s is writable in session %s; guard it again with: isolait deny write %s\n", p, id, printable(args[0]))
			if strings.Contains(p, "/.git/") && strings.HasPrefix(filepath.Base(p), "config") {
				fmt.Fprintln(w, "note: settings in it can make git run commands on the host; see what changed in it with `isolait review` before you use git there")
			}
		}
		if limit > 0 {
			sayLimits(w, base, id, "write", c.Path)
			if c.Held {
				fmt.Fprintln(w, "note: a program that works in it then goes on writing to the host until it ends")
			}
			return changed(cmd, d, base, id, nil, nil)
		}
		rel, _ := inProject(before.Workdir, []string{c.Path})
		var refused error
		if save, _ := cmd.Flags().GetBool("save"); save && len(rel) == 0 {
			cmd.Flags().Set("save", "false") // it is still listed at the end
			refused = fmt.Errorf("the change holds for this session, but only paths in the session's own directory can be saved, and %s is not", p)
		}
		if allow && c.Already && !slices.Contains(before.Guard.Opened, c.Path) {
			if save, _ := cmd.Flags().GetBool("save"); save {
				cmd.Flags().Set("save", "false")
				fmt.Fprintln(w, "nothing was saved: no setting guards it")
			}
		}
		added := !allow && !c.Already && !slices.Contains(before.Guard.Opened, c.Path)
		return errors.Join(refused, changed(cmd, d, base, id, func(now *changes) {
			if !allow && c.Already {
				added = slices.Contains(now.End.Guard, c.Path) // the user guarded it before, in this session
				return
			}
			now.End.Guard = without(now.End.Guard, []string{c.Path})
			if added || !allow && !c.Held && len(rel) == 0 { // in a directory that was added, no setting says it
				now.End.Guard = append(now.End.Guard, c.Path)
			}
		}, func(s *config.Saved, others config.Grants) { saveWrite(s, others, rel[0], allow, added) }))
	}
	if allow {
		c.Flags().BoolVar(&yes, "yes", false, "copy a held folder to the host without asking")
	}
	c.Flags().BoolVar(&force, "force", false, "go on although processes use the folder")
	if withSave(c); allow {
		withFor(c)
	}
	return c
}

// ask puts a yes-or-no question on the terminal. Without one it refuses, naming the flag that answers it.
func ask(cmd *cobra.Command, question string) (bool, error) {
	in, ok := cmd.InOrStdin().(*os.File)
	if !ok || !pty.IsTerminal(int(in.Fd())) {
		return false, errors.New("nothing was done: re-run with --yes")
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "%s [y/N] ", question)
	var a string
	fmt.Fscanln(in, &a)
	return a == "y" || a == "Y" || a == "yes", nil
}

// printable replaces control characters: names in a project come from the agent and must not drive the terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) { // Cf: invisible marks, some of which turn the text around
			return '?'
		}
		return r
	}, s)
}

func denyCmd(d deps) *cobra.Command {
	cmd := &cobra.Command{Use: "deny", Short: "Withdraw access granted with allow"}
	cmd.AddCommand(egressChangeCmd(d, "deny"), writeCmd(d, false), toolChangeCmd(d, false))
	cmd.AddCommand(withSave(&cobra.Command{
		Use: "port <port|range>", Short: "Close open port grants and end their connections", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			base, id, err := target(cmd, d, nil)
			if err != nil {
				return err
			}
			r, err := daemon.DenyPorts(base, id, args[0])
			if err != nil {
				return err
			}
			if len(r.Changed) == 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "%s is not open; open ports: %s\n", args[0], orNone(intsToStrings(r.Open)))
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "closed %s; open ports: %s\n", portList(r.Changed), orNone(intsToStrings(r.Open)))
			}
			return changed(cmd, d, base, id, nil, savesPorts(args[0], false))
		},
	}))
	return cmd
}

// egressChangeCmd is `allow egress` or `deny egress`: a level, host:NAME or cidr:RANGE, applied to the running session.
// With no argument it prints its help.
func egressChangeCmd(d deps, verb string) *cobra.Command {
	short := map[string]string{
		"allow": "Widen the running session's network: a level, a host name or an address range",
		"deny":  "Narrow the running session's network: a level (one step down), a host name or an address range; deny wins over every allow",
	}[verb]
	c := &cobra.Command{
		Use: "egress [level|provider|host:NAME|cidr:RANGE]...", Short: short, Args: cobra.ArbitraryArgs,
		Long: "Changes the network policy of a running session, without a restart. A level is tool, safe, internet or lan:\n" +
			"`allow egress LEVEL` sets the level; `deny egress LEVEL` lowers it to the level below LEVEL (`deny egress lan`\n" +
			"returns to internet). `host:NAME` and `cidr:RANGE` add an allow entry (or a deny entry with deny); a provider name\n" +
			"(`isolait egress providers`) adds each host of its set. Changes are\n" +
			"logged with the session and shown by `isolait status`.",
		RunE: func(cmd *cobra.Command, args []string) (err error) {
			if len(args) == 0 {
				return cmd.Help()
			}
			base, id, err := target(cmd, d, nil)
			if err != nil {
				return err
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			cat, err := config.LoadCatalog(p)
			if err != nil {
				return err
			}
			limit, err := limitOf(cmd)
			if err != nil {
				return err
			}
			set := func(arg string) (daemon.EgressStatus, error) {
				st, err := daemon.EgressFor(base, id, verb, arg, limit)
				if err != nil || verb != "allow" || limit != 0 || !strings.Contains(arg, ":") {
					return st, err
				}
				return daemon.EgressChange(base, id, "undeny", arg) // only what is typed here takes back a denial, once it was accepted
			}
			w := cmd.OutOrStdout()
			stays := func(entry string, st daemon.EgressStatus) {
				if by := netd.DeniedBy(st.Deny, entry); verb == "allow" && by != "" {
					fmt.Fprintf(w, "warning: %s stays closed in this session: %s is denied, and a denial wins over every allow\n", entry, by)
				}
			}
			var saves []func(s *config.Saved, others config.Grants)
			defer func() { // what was done before an error counts too
				if len(saves) == 0 {
					return
				}
				e := changed(cmd, d, base, id, nil, func(s *config.Saved, others config.Grants) {
					for _, f := range saves {
						f(s, others)
					}
				})
				if err == nil {
					err = e
				}
			}()
			for _, a := range args {
				if pr, ok := cat.Lookup(a); ok { // a provider name: one host entry per host of the set
					var st daemon.EgressStatus
					for _, h := range pr.Hosts {
						if st, err = set("host:" + h.Text); err != nil {
							return err
						}
						stays(h.Text, st)
					}
					saves = append(saves, func(s *config.Saved, others config.Grants) {
						was := slices.Contains(s.EgressProviders, a)
						s.EgressProviders = without(s.EgressProviders, []string{a})
						for _, h := range pr.Hosts {
							if verb == "deny" {
								saveDeny(s, others, h.Text, was)
							} else {
								s.EgressDeny = without(s.EgressDeny, []string{h.Text})
							}
						}
						if verb == "allow" {
							s.EgressProviders = append(s.EgressProviders, a)
						}
					})
					fmt.Fprintf(w, "%s egress %s (%d hosts) in session %s: egress %s, %d allowed, %d denied\n", verb, a, len(pr.Hosts), id, st.Level, len(st.Allow), len(st.Deny))
					if limit > 0 {
						var all []string
						for _, h := range pr.Hosts {
							all = append(all, h.Text)
						}
						sayLimits(w, base, id, "host", all...)
					}
					continue
				}
				st, err := set(a)
				if err != nil {
					return err
				}
				saves = append(saves, func(s *config.Saved, others config.Grants) {
					_, entry, isEntry := strings.Cut(a, ":")
					switch {
					case !isEntry:
						saveLevel(s, others, st.Level)
					case verb == "allow":
						if !saveAllow(s, others, entry) {
							fmt.Fprintf(w, "warning: %s is not saved: another file of yours denies it, and a denial wins\n", entry)
						}
					default:
						saveDeny(s, others, entry, false)
					}
				})
				fmt.Fprintf(w, "%s egress %s in session %s: egress %s, %d allowed, %d denied\n", verb, a, id, st.Level, len(st.Allow), len(st.Deny))
				if limit > 0 {
					if _, entry, isEntry := strings.Cut(a, ":"); isEntry {
						sayLimits(w, base, id, "host", entry)
					} else {
						sayLimits(w, base, id, "egress", a)
					}
				}
				if _, entry, ok := strings.Cut(a, ":"); ok {
					stays(entry, st)
				}
				if r, err := netd.ParseRule(strings.TrimPrefix(a, "cidr:")); verb == "allow" && err == nil {
					if n := r.AllowNote(netd.HostAddresses()); n != "" {
						fmt.Fprintf(w, "warning: %s %s\n", a, n)
					}
				}
			}
			return nil
		},
	}
	if withSave(c); verb == "allow" {
		withFor(c)
	}
	return c
}

// portList renders ports compactly: a run of consecutive ports as a range.
func portList(p []int) string {
	var parts []string
	for i := 0; i < len(p); {
		j := i
		for j+1 < len(p) && p[j+1] == p[j]+1 {
			j++
		}
		if j > i {
			parts = append(parts, fmt.Sprintf("%d-%d", p[i], p[j]))
		} else {
			parts = append(parts, fmt.Sprint(p[i]))
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}

func savesPorts(spec string, open bool) func(*config.Saved, config.Grants) {
	return func(s *config.Saved, others config.Grants) {
		ps, _ := config.PortNumbers([]any{spec}) // the session took it
		savePorts(s, others, ps, open)
	}
}

// unsavedOf takes the list of a session that the user is about to stop. In the prompt it stays for the terminal below.
func (d deps) unsavedOf(base, id string) []string {
	p, err := d.paths()
	if err != nil || d.prompt {
		return nil
	}
	st, err := daemon.Query(base, id)
	if err != nil {
		return nil
	}
	return takeUnsaved(p, st.Workdir, id)
}
