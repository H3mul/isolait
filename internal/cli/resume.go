package cli

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/keeper"
	"github.com/H3mul/isolait/internal/mounts"
	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/relay"
	"github.com/H3mul/isolait/internal/session"
	"github.com/H3mul/isolait/internal/trust"
	"github.com/spf13/cobra"
)

// keepRecords is how long a session can be resumed after it was last used.
const keepRecords = 30 * 24 * time.Hour

// ended is a session that can be resumed.
type ended struct {
	changes
	id   string
	last time.Time
	why  string // it cannot be started

	command, profile string // of the new start
}

func recordFiles(p config.Paths, id string) []string {
	files, _ := filepath.Glob(filepath.Join(p.StateDir, "workspaces", "*", "session-"+id+".json"))
	return files
}

func recordID(file string) string {
	return strings.TrimSuffix(strings.TrimPrefix(filepath.Base(file), "session-"), ".json")
}

func hasRecord(p config.Paths, id string) bool { return len(recordFiles(p, id)) > 0 }

func dropRecord(p config.Paths, workdir, id string) {
	if file, err := changesFile(p, workdir, id); err == nil {
		removeRecord(file)
	}
}

// removeRecord deletes the record and the commands of the leader prompt that belong to it.
func removeRecord(file string) error {
	os.Remove(historyFile(file))
	return os.Remove(file)
}

// usedNow makes the time of a session's record that of its last use.
func usedNow(d deps, st daemon.Status) {
	if p, err := d.paths(); err == nil && st.ID != "" {
		if file, err := changesFile(p, st.Workdir, st.ID); err == nil {
			os.Chtimes(file, time.Now(), time.Now())
		}
	}
}

// running are the sessions that run or are starting; what killed ones left behind is removed.
func running(base string) (map[string]bool, error) {
	es, err := daemon.List(base)
	ids := map[string]bool{}
	for _, e := range es {
		ids[e.ID] = true
	}
	return ids, err
}

func dropOldRecords(p config.Paths, base string) {
	ids, err := running(base)
	if err != nil {
		return
	}
	for _, f := range recordFiles(p, "*") {
		if fi, err := os.Stat(f); err == nil && time.Since(fi.ModTime()) > keepRecords && !ids[recordID(f)] {
			removeRecord(f)
		}
	}
}

// endedSessions are the sessions of all directories that ended, the last used first, and the ids of those that run.
func endedSessions(p config.Paths, base string) ([]ended, map[string]bool, error) {
	ids, err := running(base)
	if err != nil {
		return nil, nil, err
	}
	var out []ended
	for _, f := range recordFiles(p, "*") {
		e := ended{id: recordID(f)}
		fi, err := os.Stat(f)
		if err != nil || !session.ValidID(e.id) || ids[e.id] {
			continue
		}
		if e.changes, err = readChanges(f); err != nil || e.Throwaway || !filepath.IsAbs(e.Workdir) {
			continue
		}
		e.last = fi.ModTime()
		// the folder of the record is named after the real path
		if now, err := changesFile(p, e.Workdir, e.id); err != nil {
			e.why = "its folder is gone"
		} else if now != f {
			e.why = "its path leads to another folder now"
		} else if fi, err := os.Stat(e.Workdir); err != nil || !fi.IsDir() {
			e.why = "its folder is gone"
		}
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b ended) int { return cmp.Or(b.last.Compare(a.last), strings.Compare(a.id, b.id)) })
	return out, ids, nil
}

func resumeCmd(d deps) *cobra.Command {
	var last, detached bool
	c := &cobra.Command{
		Use:   "resume [--sid ID | --last] [-d] [agent [args...]]",
		Short: "Start an ended session again, with the settings that it had",
		Long: "Lists the sessions that ended, from every directory, and starts the chosen one again in its own directory: with the\n" +
			"flags of its start, and with what was opened and closed while it ran. The rest is as your configuration says now.\n" +
			"Before the agent starts, a box shows what differs from your configuration.\n\n" +
			"Without an agent it opens a shell. isolait does not keep conversations; agents do: `isolait resume claude -r`.\n" +
			"A session can be resumed for 30 days after its last use, unless it was started with --ephemeral.",
		Example: "  isolait resume claude -r\n  isolait resume --last",
		Args:    cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := d.paths()
			if err != nil {
				return err
			}
			base, err := d.runtime()
			if err != nil {
				return err
			}
			sid, _ := cmd.Flags().GetString("sid")
			if sid != "" && last {
				return errors.New("--sid and --last name two sessions; use one")
			}
			all, started, err := endedSessions(p, base)
			if err != nil {
				return err
			}
			e, err := chooseEnded(cmd, base, all, started, sid, last)
			if err != nil {
				return err
			}
			if e.why != "" {
				return fmt.Errorf("session %s cannot be resumed: %s (%s)", e.id, e.why, printable(e.Workdir))
			}
			if err := os.Chdir(e.Workdir); err != nil {
				return err
			}
			os.Setenv("PWD", e.Workdir)
			return runStart(cmd, d, startOptions{args: agentOrShell(args), flags: e.Flags, ro: e.RO, detached: detached, resume: &e})
		},
	}
	c.Flags().SetInterspersed(false)
	c.Flags().BoolVar(&last, "last", false, "resume the session that was used last")
	c.Flags().BoolVarP(&detached, "detach", "d", false, "start the session without attaching to it")
	return c
}

func chooseEnded(cmd *cobra.Command, base string, all []ended, started map[string]bool, sid string, last bool) (ended, error) {
	if sid != "" {
		for _, e := range all {
			if e.id == sid {
				return e, nil
			}
		}
		if ids, err := running(base); err == nil && ids[sid] || started[sid] {
			return ended{}, fmt.Errorf("session %s is running or starting; use `isolait attach %s`", printable(sid), printable(sid))
		}
		return ended{}, fmt.Errorf("there is no session %s to resume; `isolait resume` lists them", printable(sid))
	}
	if len(all) == 0 {
		return ended{}, errors.New("there is no session to resume")
	}
	if last {
		return all[0], nil
	}
	home, _ := os.UserHomeDir()
	names := []string{"session", "folder", "ran", "last used", "changes"}
	var rows []relay.Row
	for _, e := range all {
		what := strings.Join(e.summary(home), ", ")
		if e.why != "" {
			what = e.why
		}
		rows = append(rows, relay.Row{Cells: []string{e.id, keeper.Tilde(e.Workdir, home), cmp.Or(e.Program, "?"), ago(time.Since(e.last)), cmp.Or(what, "none")}, Off: e.why != ""})
	}
	in, _, err := terminalFiles(cmd)
	if err != nil {
		for _, r := range rows {
			fmt.Fprintln(cmd.OutOrStdout(), printable(strings.Join(r.Cells, "  ")))
		}
		return ended{}, errors.New("choose one with --sid ID or --last; the list to choose from needs a terminal")
	}
	i, err := relay.PickHere(in, "isolait resume", names, rows)
	if errors.Is(err, relay.ErrNoAnswer) {
		return ended{}, nothingStarted(cmd)
	} else if err != nil {
		return ended{}, err
	}
	return all[i], nil
}

func nothingStarted(cmd *cobra.Command) error {
	fmt.Fprintln(cmd.ErrOrStderr(), "nothing was started")
	return &ExitError{Code: 130}
}

func ago(d time.Duration) string {
	n, unit := int(d.Hours()/24), "day"
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		n, unit = int(d.Minutes()), "minute"
	case d < 24*time.Hour:
		n, unit = int(d.Hours()), "hour"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s ago", n, unit)
}

// openedBy is what settings open, in the form of openedNow.
func openedBy(c config.Config, eg config.EgressConfig, access map[string]string, workdir string) opened {
	o := opened{Level: cmp.Or(eg.Level, string(netd.DefaultLevel)), Allow: eg.Allow, Deny: eg.Deny, Ports: c.Ports, Tools: map[string]string{}}
	for _, m := range c.Mounts {
		o.Mounts = append(o.Mounts, asMounted(m))
	}
	for _, g := range c.GuardOpen {
		o.Open = append(o.Open, path.Join("/workspaces", mounts.NameFor(workdir), g))
	}
	for n, how := range access {
		if how != config.ToolOff {
			o.Tools[n] = how
		}
	}
	return o
}

// asMounted is m as a session has it: by its real path, with the name that this one does not give, and a file read-only.
func asMounted(m config.Mount) config.Mount {
	name := cmp.Or(m.As, mounts.NameFor(m.Path))
	if real, err := filepath.EvalSymlinks(m.Path); err == nil {
		m.Path = real
	}
	if m.As = name; name == mounts.NameFor(m.Path) {
		m.As = ""
	}
	if fi, err := os.Stat(m.Path); err == nil && !fi.IsDir() {
		m.RO = true
	}
	return m
}

// again puts what changed between from and to on top of base. What base denies stays denied.
func again(from, to, base opened) opened {
	o := apply(from, to, base)
	o.Deny = join(base.Deny, without(to.Deny, from.Deny))
	o.Allow = join(without(base.Allow, without(from.Allow, to.Allow)), without(to.Allow, from.Allow, base.Deny))
	return o
}

// undo takes the changes of c out of now: the settings that a resumed session is compared with, so that the changes are the
// same at the next resume.
func undo(c changes, now opened) opened { return apply(c.End, c.Start, now) }

func apply(from, to, base opened) opened {
	o := opened{Level: base.Level, Tools: maps.Clone(base.Tools)}
	was, is, now := rank(from.Level), rank(to.Level), rank(base.Level)
	if is > was && is > now || is < was && is < now {
		o.Level = to.Level
	}
	if o.RO = base.RO; from.RO != to.RO {
		o.RO = to.RO
	}
	o.Allow, o.Deny = move(from.Allow, to.Allow, base.Allow), move(from.Deny, to.Deny, base.Deny)
	o.Ports = move(from.Ports, to.Ports, base.Ports)
	o.Open, o.Guard = move(from.Open, to.Open, base.Open), move(from.Guard, to.Guard, base.Guard)
	more, gone := without(to.Mounts, from.Mounts), without(mountPaths(from.Mounts), mountPaths(to.Mounts))
	o.Mounts = append(slices.DeleteFunc(slices.Clone(base.Mounts), func(m config.Mount) bool {
		return slices.Contains(gone, m.Path) || slices.Contains(mountPaths(more), m.Path)
	}), more...)
	if o.Tools == nil {
		o.Tools = map[string]string{}
	}
	for _, ts := range []map[string]string{from.Tools, to.Tools} {
		for n := range ts {
			if how := treatment(to.Tools, n); how == treatment(from.Tools, n) {
				continue
			} else if how == config.ToolOff {
				delete(o.Tools, n)
			} else {
				o.Tools[n] = how
			}
		}
	}
	return o
}

func rank(level string) int {
	l, err := netd.ParseLevel(level)
	if err != nil {
		return 0
	}
	return l.Rank()
}

func move[T comparable](from, to, base []T) []T {
	return join(without(base, without(from, to)), without(to, from))
}

func join[T comparable](a, b []T) []T { return append(slices.Clone(a), without(b, a)...) }

func mountPaths(ms []config.Mount) (out []string) {
	for _, m := range ms {
		out = append(out, m.Path)
	}
	return out
}

// changedIn gives h what the session c changed in the guard of the workspace name; now is what holds.
func changedIn(c changes, now opened, name string, h *daemon.Hold) {
	in := func(paths []string) (out []string) {
		for _, p := range paths {
			if rel, ok := strings.CutPrefix(p, "/workspaces/"+name+"/"); ok {
				out = append(out, rel)
			}
		}
		return out
	}
	h.Guard, h.Open, h.Shut = in(now.Guard), in(now.Open), in(without(c.Start.Open, c.End.Open))
}

// summary is what the session changed, for the list.
func (e ended) summary(home string) []string {
	var out []string
	for _, l := range difference(e.Start, e.End, e.Workdir, home) {
		l, _, _ = strings.Cut(l, " · ")
		out = append(out, strings.TrimPrefix(l, "+ "))
	}
	return out
}

// difference says in lines what is open (+) and closed (-) in is and not in was.
func difference(was, is opened, workdir, home string) (out []string) {
	add := func(mark, format string, a ...any) { out = append(out, mark+" "+fmt.Sprintf(format, a...)) }
	if a, b := rank(was.Level), rank(is.Level); b > a {
		add("+", "egress %s", is.Level)
	} else if b < a {
		add("-", "egress only %s", is.Level)
	}
	if is.RO && !was.RO {
		add("-", "write · the session's folder is read-only")
	} else if was.RO && !is.RO {
		add("+", "write · the session's folder is writable")
	}
	for _, h := range without(is.Allow, was.Allow) {
		add("+", "egress %s", h)
	}
	for _, h := range without(was.Allow, is.Allow, is.Deny) {
		add("-", "egress %s", h)
	}
	for _, h := range without(is.Deny, was.Deny) {
		add("-", "egress %s · denied", h)
	}
	if ps := without(is.Ports, was.Ports); len(ps) > 0 {
		add("+", "port %s", portList(slices.Sorted(slices.Values(ps))))
	}
	if ps := without(was.Ports, is.Ports); len(ps) > 0 {
		add("-", "port %s", portList(slices.Sorted(slices.Values(ps))))
	}
	for _, m := range without(is.Mounts, was.Mounts) {
		how := "writable"
		if m.RO {
			how = "read-only"
		}
		add("+", "mount %s · %s", keeper.Tilde(m.Path, home), how)
	}
	for _, m := range without(mountPaths(was.Mounts), mountPaths(is.Mounts)) {
		add("-", "mount %s", keeper.Tilde(m, home))
	}
	short := func(p string) string {
		return strings.TrimPrefix(p, "/workspaces/"+mounts.NameFor(workdir)+"/")
	}
	for _, f := range without(is.Open, was.Open) {
		add("+", "write %s · on this machine, with what is held in it", short(f))
	}
	for _, f := range join(without(was.Open, is.Open), without(is.Guard, was.Guard)) {
		add("-", "write %s", short(f))
	}
	names := slices.Sorted(maps.Keys(is.Tools))
	for _, n := range names {
		how := is.Tools[n]
		if how == treatment(was.Tools, n) {
			continue
		}
		what := map[string]string{config.ToolDirect: " · gives the agent the credential", config.ToolNoAsk: " · runs without a question"}[how]
		add("+", "tool %s: %s%s", n, how, what)
	}
	for _, n := range slices.Sorted(maps.Keys(was.Tools)) {
		if treatment(is.Tools, n) == config.ToolOff && treatment(was.Tools, n) != config.ToolOff {
			add("-", "tool %s", n)
		}
	}
	return out
}

// flagLines says what the flags of the session's start change.
func flagLines(was, is config.Config, profile, now string) (out []string) {
	if now != profile {
		out = append(out, "+ profile "+now)
	}
	for _, f := range []struct {
		was, is bool
		what    string
	}{
		{was.InheritEnv, is.InheritEnv, "all variables of this terminal (inherit_env)"},
		{was.InheritPath, is.InheritPath, "the programs on your PATH (inherit_path)"},
		{was.AllowUserns, is.AllowUserns, "nested user namespaces, which weaken the sandbox (allow_userns)"},
	} {
		if f.was != f.is {
			out = append(out, map[bool]string{true: "+ ", false: "- "}[f.is]+f.what)
		}
	}
	for _, v := range without(is.Env, was.Env) {
		out = append(out, "+ variable "+v+" of this terminal")
	}
	had := map[string]bool{}
	for _, u := range was.Egress.Providers {
		had[u.Name] = true
	}
	for _, u := range is.Egress.Providers {
		if !had[u.Name] {
			out = append(out, "+ egress provider "+u.Name)
		}
	}
	return out
}

const headOverrides = "isolait session overrides"

// showOverrides shows what a resumed session has that the settings of the project and the global ones do not say, or say
// otherwise. In a terminal the user has to close it before anything starts.
func showOverrides(cmd *cobra.Command, p config.Paths, wd string, is config.Config, now opened, e ended, attached bool) error {
	plain, err := config.Load(p, wd, config.Layer{}, trust.Open(p.StateDir))
	if err != nil {
		return err
	}
	eg, _, err := plain.Egress(e.command, os.LookupEnv)
	if err != nil {
		return err
	}
	_, access, _, err := plain.SecretTools()
	if err != nil {
		return err
	}
	plain.Config.Egress = eg
	home, _ := os.UserHomeDir()
	was := openedBy(plain.Config, eg, access, wd)
	was.RO = e.RO && !now.RO // it started with --ro, so that it is writable is worth a line
	lines := append(flagLines(plain.Config, is, plain.Profile, e.profile), difference(was, now, wd, home)...)
	for _, h := range both(without(e.End.Allow, e.Start.Allow), eg.Deny) {
		lines = append(lines, "not brought back: "+h+", which your settings deny")
	}
	if len(lines) == 0 {
		return nil
	}
	head := []string{e.id + " · " + keeper.Tilde(wd, home), "", "differs from your settings, for this session:"}
	if attached {
		in := cmd.InOrStdin().(*os.File)
		err := relay.ShowHere(in, headOverrides, append(head, lines...))
		if errors.Is(err, relay.ErrNoAnswer) {
			return nothingStarted(cmd)
		}
		if err != nil {
			return err
		}
	}
	printLines(cmd.ErrOrStderr(), append(head[2:], lines...))
	return nil
}
