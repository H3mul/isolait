package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/mounts"
	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/session"
	"github.com/H3mul/isolait/internal/trust"
	"github.com/spf13/cobra"
)

// opened is what the commands of a running session can change, at one moment. Guard paths are as the sandbox sees them.
type opened struct {
	Level       string
	Allow, Deny []string
	Ports       []int
	Mounts      []config.Mount
	Open, Guard []string
	Tools       map[string]string
	RO          bool // the session's own directory
}

// changes is what isolait keeps about a session outside of it: to list what was not saved when the session has ended, and
// to resume it. The file has no values of variables and no arguments of the agent.
type changes struct {
	Workdir    string
	Start, End opened // the settings it started with, and those with everything that changed since

	Program   string       // what it ran
	Flags     config.Layer // of its start
	RO        bool         // --ro
	Throwaway bool         // --ephemeral: not to be resumed
	Shown     bool         // the user saw the list
}

func openedNow(st daemon.Status) opened {
	o := opened{Level: st.Egress.Level, Deny: st.Egress.Deny, Ports: st.Ports, Open: st.Guard.Opened, Tools: map[string]string{}}
	o.Allow = without(st.Egress.Allow, st.Egress.Lent, timedTargets(st, "host"))
	o.Open = without(o.Open, timedTargets(st, "write"))
	o.Ports = slices.DeleteFunc(slices.Clone(o.Ports), func(p int) bool { return slices.Contains(timedTargets(st, "port"), fmt.Sprint(p)) })
	for _, m := range st.Mounts {
		if m.Path == rootOf(st.Workdir) {
			o.RO = m.Mode == "ro"
			continue
		}
		c := config.Mount{Path: m.Src, RO: m.Mode == "ro"}
		if n := strings.TrimPrefix(m.Path, "/workspaces/"); n != mounts.NameFor(m.Src) {
			c.As = n
		}
		o.Mounts = append(o.Mounts, c)
	}
	for _, t := range st.Tools {
		o.Tools[t.Name] = t.How
	}
	for _, t := range st.Timed { // what held before: a grant for a time is not kept
		switch {
		case t.Kind == "egress":
			o.Level = t.Was
		case t.Kind == "tool" && t.Was == "":
			delete(o.Tools, t.Target)
		case t.Kind == "tool":
			o.Tools[t.Target] = t.Was
		}
	}
	return o
}

func changesFile(p config.Paths, workdir, id string) (string, error) {
	_, real, err := config.PolicyPath(p.GlobalDir, workdir)
	return filepath.Join(p.StateDir, "workspaces", config.ProjectID(real), "session-"+id+".json"), err
}

func writeChanges(file string, c changes) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	return profile.WriteAtomic(file, b, 0o600)
}

// lockChanges lets one process at a time change the records of a project.
func lockChanges(file string) (unlock func(), err error) {
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return nil, err
	}
	d, err := os.Open(filepath.Dir(file))
	if err != nil {
		return nil, err
	}
	for err = syscall.EINTR; err == syscall.EINTR; {
		err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX)
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return func() { d.Close() }, nil
}

// noteStart keeps what a session started with.
func noteStart(p config.Paths, id string, c changes) error {
	file, err := changesFile(p, c.Workdir, id)
	if err != nil {
		return err
	}
	unlock, err := lockChanges(file)
	if err != nil {
		return err
	}
	defer unlock()
	return writeChanges(file, c)
}

// noteEnd keeps the present state of a session for the list at its end. note adds what the session itself does not know.
func noteEnd(p config.Paths, base string, st daemon.Status, note func(c *changes)) error {
	file, err := changesFile(p, st.Workdir, st.ID)
	if err != nil {
		return err
	}
	unlock, err := lockChanges(file)
	if err != nil {
		return err
	}
	defer unlock()
	c, err := readChanges(file)
	if err != nil { // a session of an older isolait has none
		return nil
	}
	if st, err = daemon.Query(base, st.ID); err != nil { // again: another change may have come before the lock
		return err
	}
	guard := c.End.Guard
	c.End = openedNow(st)
	c.End.Guard = guard
	if c.End.RO && !c.Start.RO { // what was writable in it is not said to be closed: it is again when the directory is writable
		c.End.Open = append(c.End.Open, without(pathsIn(rootOf(c.Workdir), c.Start.Open), c.End.Open)...)
	}
	if note != nil {
		note(&c)
	}
	return writeChanges(file, c)
}

// changed is called after each command that changed a running session: it keeps the present state for the list at the
// end, and with save it also changes the saved file of the project.
func changed(cmd *cobra.Command, d deps, base, id string, note func(c *changes), save func(s *config.Saved, others config.Grants)) error {
	p, err := d.paths()
	if err != nil {
		return err
	}
	st, err := daemon.Query(base, id)
	if err != nil {
		return err
	}
	if err := noteEnd(p, base, st, note); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: this change will not be listed when the session ends: %v\n", err)
	}
	if yes, err := cmd.Flags().GetBool("save"); err != nil || !yes {
		return nil
	}
	fail := func(err error) error {
		return fmt.Errorf("the change holds for this session, but it was not saved: %w", err)
	}
	tr := trust.Open(p.StateDir)
	res, err := config.LoadUnsaved(p, st.Workdir, tr)
	if err != nil {
		return fail(err)
	}
	others, err := res.Grants()
	if err != nil {
		return fail(err)
	}
	if _, err := config.UpdateSaved(p, st.Workdir, tr, func(s *config.Saved) { save(s, others) }); err != nil {
		return fail(err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "saved for %s: it holds in each later session there (isolait workspace saved)\n", printable(st.Workdir))
	return nil
}

type saveFunc = func(s *config.Saved, others config.Grants)

// savesRequest is what the typed command would save for a request; it is told the project's directory.
func savesRequest(kind string, targets ...string) func(workdir string) saveFunc {
	target := targets[0]
	return func(workdir string) saveFunc {
		switch kind {
		case "port":
			return savesPorts(target, true)
		case "host":
			return func(s *config.Saved, others config.Grants) {
				for _, t := range targets {
					saveAllow(s, others, t)
				}
			}
		case "egress":
			return func(s *config.Saved, others config.Grants) { saveLevel(s, others, target) }
		case "write":
			if rel, _ := inProject(workdir, []string{target}); len(rel) == 1 {
				return func(s *config.Saved, others config.Grants) { saveWrite(s, others, rel[0], true, false) }
			}
		}
		return nil
	}
}

// wouldSave says how the saved settings of a session's project would differ with a change, and writes nothing. It is empty
// when they would not, or cannot be read.
func wouldSave(p config.Paths, base, id string, change func(workdir string) saveFunc) []string {
	st, err := daemon.Query(base, id)
	if err != nil {
		return nil
	}
	return savedDiff(p, st.Workdir, change(st.Workdir))
}

func savedDiff(p config.Paths, workdir string, save saveFunc) []string {
	if save == nil {
		return nil
	}
	res, err := config.LoadUnsaved(p, workdir, trust.Open(p.StateDir))
	if err != nil {
		return nil
	}
	others, err := res.Grants()
	if err != nil {
		return nil
	}
	s, err := config.ReadSaved(p.GlobalDir, workdir)
	if err != nil {
		return nil
	}
	if s == nil {
		s = &config.Saved{}
	}
	before := s.Lines()
	save(s, others)
	after := s.Lines()
	var out []string
	for _, l := range without(before, after) {
		out = append(out, "- "+l)
	}
	for _, l := range without(after, before) {
		out = append(out, "+ "+l)
	}
	return out
}

// withSave adds --save to a command that changes a running session.
func withSave(c *cobra.Command) *cobra.Command {
	c.Flags().Bool("save", false, "also apply this in each later session in this project")
	return c
}

func readChanges(file string) (c changes, err error) {
	b, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	return c, err
}

// takeUnsaved returns the list for a session and notes that, so that it is shown in one place only.
func takeUnsaved(p config.Paths, workdir, id string) []string {
	file, err := changesFile(p, workdir, id)
	if err != nil {
		return nil
	}
	unlock, err := lockChanges(file)
	if err != nil {
		return nil
	}
	defer unlock()
	c, err := readChanges(file)
	if err != nil || c.Shown {
		return nil
	}
	if c.Shown = true; c.Throwaway {
		err = removeRecord(file)
	} else {
		err = writeChanges(file, c)
	}
	if err != nil {
		return nil
	}
	return unsavedLines(p, id, c)
}

// oldUnsaved returns the lists of the sessions in workdir that ended where nobody saw it.
func oldUnsaved(p config.Paths, base, workdir string) []string {
	pattern, err := changesFile(p, workdir, "*")
	if err != nil {
		return nil
	}
	var out []string
	files, _ := filepath.Glob(pattern)
	for _, f := range files {
		id := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "session-"), ".json")
		if _, err := os.Stat(session.Dir(base, id)); !session.ValidID(id) || err == nil && alive(base, id) {
			continue
		}
		if l := takeUnsaved(p, workdir, id); len(l) > 0 {
			l[0] = strings.Replace(l[0], "this session", "session "+id, 1)
			out = append(out, l...)
		}
	}
	return out
}

func alive(base, id string) bool { _, err := daemon.Query(base, id); return err == nil }

func printLines(w io.Writer, lines []string) {
	for _, l := range lines {
		fmt.Fprintln(w, printable(l))
	}
}

func unsavedLines(p config.Paths, id string, c changes) []string {
	res, err := config.Load(p, c.Workdir, config.Layer{}, trust.Open(p.StateDir))
	if err != nil {
		return nil // the next start names what is wrong with the settings
	}
	now, err := res.Grants()
	if err != nil {
		return nil
	}
	file, _, err := config.PolicyPath(p.GlobalDir, c.Workdir)
	if err != nil {
		return nil
	}
	saved := config.Saved{}
	if res.Saved != nil {
		saved = *res.Saved
	}
	lines := notSaved(c, now, res.Policy(), saved)
	if len(lines) == 0 {
		return nil
	}
	out := []string{"not saved; `isolait resume --sid " + id + "` brings them back:"}
	if c.Throwaway {
		out[0] = "not saved, gone with this session:"
	}
	for _, l := range lines {
		out = append(out, "  "+l)
	}
	where := "to keep them, put them at the top of "
	if res.PolicyFile != "" {
		where = "to keep them, put them at the top of, or in place of the same keys in, "
	}
	return append(out, where+file, "(isolait workspace edit)")
}

// notSaved compares the end of a session with its start and leaves out what the settings, now, do anyway. A list that the
// user's file has is given whole, so that the line can take its place.
func notSaved(c changes, now config.Grants, own config.Layer, saved config.Saved) []string {
	var out []string
	add := func(line, remark string) {
		if remark != "" {
			line += "   # " + remark
		}
		out = append(out, line)
	}
	const clearIt = "isolait workspace saved --clear"
	if l := c.End.Level; l != c.Start.Level && l != now.Level {
		remark := ""
		if l == string(netd.LevelInternet) || l == string(netd.LevelLan) {
			remark = "opens the network to everything of level " + l
		}
		if saved.Egress != nil {
			remark = "a saved level wins over it: " + clearIt
		}
		add(config.Line("egress", l), remark)
	}
	if c.End.RO != c.Start.RO {
		add(map[bool]string{true: "# the session's directory was made read-only: start with --ro", false: "# the session's directory was made writable: start without --ro"}[c.End.RO], "")
	}
	// what was allowed and denied again is as before, where only named hosts are open
	allowed := without(c.End.Allow, c.Start.Allow)
	denied := without(c.End.Deny, c.Start.Deny, now.Deny)
	if c.End.Level == string(netd.LevelTool) || c.End.Level == string(netd.LevelSafe) {
		denied = without(denied, allowed)
	}
	if a := without(allowed, c.End.Deny, now.Allow, now.Names); len(a) > 0 {
		remark := ""
		if slices.ContainsFunc(a, func(e string) bool { r, err := netd.ParseRule(e); return err == nil && r.OverlapsPrivate() }) {
			remark = "opens private addresses"
		}
		add(config.Line("egress_allow", append(slices.Clone(own.EgressAllow), without(a, own.EgressAllow)...)), remark)
	}
	if len(denied) > 0 {
		add(config.Line("egress_deny", append(slices.Clone(own.EgressDeny), without(denied, own.EgressDeny)...)), "")
	}

	// what was closed can only be said by leaving it out, where the user's own file opens it
	closedElsewhere := func(what string, isSaved bool) {
		if isSaved {
			add("# "+what+" was closed, and is saved as open: "+clearIt, "")
		} else {
			add("# "+what+" was closed; another file of yours opens it", "")
		}
	}
	ownPorts, _ := config.PortNumbers(own.Ports)
	savedPorts, _ := config.PortNumbers(saved.Ports)
	ports, closed := without(c.End.Ports, c.Start.Ports, now.Ports), both(without(c.Start.Ports, c.End.Ports), now.Ports)
	if len(ports) > 0 || len(both(closed, ownPorts)) > 0 {
		add(config.Line("ports", config.PortList(append(without(ownPorts, closed), ports...))), "")
	}
	if rest := without(closed, ownPorts); len(rest) > 0 {
		closedElsewhere("port "+portList(rest), len(both(rest, savedPorts)) > 0)
	}

	paths := func(ms []config.Mount) (out []string) {
		for _, m := range ms {
			out = append(out, m.Path)
		}
		return out
	}
	dirs, gone := without(c.End.Mounts, c.Start.Mounts, now.Mounts), both(without(paths(c.Start.Mounts), paths(c.End.Mounts)), paths(now.Mounts))
	if len(dirs) > 0 || len(both(gone, paths(own.Mounts))) > 0 {
		list := slices.DeleteFunc(slices.Clone(own.Mounts), func(m config.Mount) bool {
			return slices.Contains(gone, m.Path) || slices.Contains(paths(dirs), m.Path)
		})
		add(config.Line("mounts", config.MountList(append(list, dirs...))), "")
	}
	for _, g := range without(gone, paths(own.Mounts)) {
		closedElsewhere(g, slices.Contains(paths(saved.Mounts), g))
	}

	open, far := inProject(c.Workdir, without(c.End.Open, c.Start.Open))
	shut, _ := inProject(c.Workdir, without(c.Start.Open, c.End.Open))
	guard, _ := inProject(c.Workdir, c.End.Guard)
	open, shut = without(open, now.GuardOpen), both(append(shut, guard...), now.GuardOpen)
	if len(open) > 0 || len(both(shut, own.GuardOpen)) > 0 {
		remark := ""
		if len(open) > 0 {
			remark = "lets the agent write what your own tools run, or what is held back from the host"
		}
		add(config.Line("guard_open", append(without(own.GuardOpen, shut, open), open...)), remark)
	}
	for _, g := range without(shut, own.GuardOpen) {
		closedElsewhere(g, slices.Contains(saved.GuardOpen, g))
	}
	for _, g := range far {
		add("# "+g+" was writable; it is in a directory that was added, which has no setting here", "")
	}
	if guard = without(guard, now.GuardFiles); len(guard) > 0 {
		add(config.Line("guard_files", append(without(own.GuardFiles, guard), guard...)), "")
	}

	tools, remarks := maps.Clone(own.ToolAccess), []string{}
	if tools == nil {
		tools = map[string]string{}
	}
	names := map[string]bool{}
	for _, m := range []map[string]string{c.Start.Tools, c.End.Tools} {
		for n := range m {
			names[n] = true
		}
	}
	n := 0
	for _, name := range slices.Sorted(maps.Keys(names)) {
		how := treatment(c.End.Tools, name)
		if how == treatment(c.Start.Tools, name) || how == treatment(now.Tools, name) {
			continue
		}
		n++
		tools[name] = how
		switch how {
		case config.ToolDirect:
			remarks = append(remarks, name+": gives the agent the credential")
		case config.ToolNoAsk:
			remarks = append(remarks, name+": runs without a question")
		}
		if saved.ToolAccess[name] != "" {
			remarks = append(remarks, name+": the saved value wins over it: "+clearIt)
		}
	}
	if n > 0 {
		add(config.Line("tool_access", tools), strings.Join(remarks, "; "))
	}
	return out
}

func treatment(m map[string]string, name string) string {
	if h := m[name]; h != "" {
		return h
	}
	return config.ToolOff
}

// inProject splits paths of the sandbox into those in the session's own directory, relative to it, and the others.
func inProject(workdir string, paths []string) (rel, others []string) {
	root := "/workspaces/" + mounts.NameFor(workdir) + "/"
	for _, p := range paths {
		if r, ok := strings.CutPrefix(p, root); ok {
			rel = append(rel, r)
		} else {
			others = append(others, p)
		}
	}
	return rel, others
}

func pathsIn(dir string, paths []string) []string {
	return slices.DeleteFunc(slices.Clone(paths), func(p string) bool { return !strings.HasPrefix(p, dir+"/") })
}

func without[T comparable](list []T, drop ...[]T) []T {
	var out []T
	for _, x := range list {
		if !slices.ContainsFunc(drop, func(d []T) bool { return slices.Contains(d, x) }) {
			out = append(out, x)
		}
	}
	return out
}

func both[T comparable](a, b []T) []T { return without(a, without(a, b)) }

// The changes of the saved file. Each gets what the other files of the project grant.

func saveLevel(s *config.Saved, others config.Grants, level string) {
	s.Egress = &level
	if level == others.Level {
		s.Egress = nil
	}
}

// saveAllow reports false when another file of the user denies entry: a denial wins, so saving it would do nothing.
func saveAllow(s *config.Saved, others config.Grants, entry string) bool {
	s.EgressDeny = without(s.EgressDeny, []string{entry})
	if slices.Contains(others.Deny, entry) {
		return false
	}
	if !slices.Contains(others.Allow, entry) {
		s.EgressAllow = append(without(s.EgressAllow, []string{entry}), entry)
	}
	return true
}

// saveDeny takes back what was saved for entry. It writes a denial when something else may still open it.
func saveDeny(s *config.Saved, others config.Grants, entry string, wasSaved bool) {
	level := others.Level
	if s.Egress != nil {
		level = *s.Egress
	}
	named := level == string(netd.LevelTool) || level == string(netd.LevelSafe)
	wasSaved = wasSaved || slices.Contains(s.EgressAllow, entry)
	s.EgressAllow = without(s.EgressAllow, []string{entry})
	if !wasSaved || !named || slices.Contains(others.Allow, entry) || slices.Contains(others.Names, entry) {
		s.EgressDeny = append(without(s.EgressDeny, []string{entry}), entry)
	}
}

func savePorts(s *config.Saved, others config.Grants, ports []int, open bool) {
	mine, _ := config.PortNumbers(s.Ports)
	shut, _ := config.PortNumbers(s.Without.Ports)
	mine, shut = without(mine, ports), without(shut, ports)
	if open {
		mine = append(mine, without(ports, others.Ports)...)
	} else {
		shut = append(shut, both(ports, others.Ports)...)
	}
	s.Ports, s.Without.Ports = config.PortList(mine), config.PortList(shut)
}

func saveMount(s *config.Saved, others config.Grants, m config.Mount, open bool) {
	same := func(o config.Mount) bool { return o.Path == m.Path }
	s.Mounts = slices.DeleteFunc(s.Mounts, same)
	s.Without.Mounts = without(s.Without.Mounts, []string{m.Path})
	switch {
	case open && !slices.Contains(others.Mounts, m):
		s.Mounts = append(s.Mounts, m)
	case !open && slices.ContainsFunc(others.Mounts, same):
		s.Without.Mounts = append(s.Without.Mounts, m.Path)
	}
}

// saveWrite keeps an opened path, or one that is guarded again; added says that the user guards a path of their own.
func saveWrite(s *config.Saved, others config.Grants, path string, open, added bool) {
	one := []string{path}
	mine := slices.Contains(s.GuardFiles, path) && !slices.Contains(others.GuardFiles, path)
	s.GuardOpen, s.GuardFiles, s.Without.GuardOpen = without(s.GuardOpen, one), without(s.GuardFiles, one), without(s.Without.GuardOpen, one)
	elsewhere := slices.Contains(others.GuardOpen, path)
	added = added || !open && mine
	switch {
	case open && !mine && !elsewhere:
		s.GuardOpen = append(s.GuardOpen, path)
	case !open:
		if elsewhere {
			s.Without.GuardOpen = append(s.Without.GuardOpen, path)
		}
		if added && !slices.Contains(others.GuardFiles, path) {
			s.GuardFiles = append(s.GuardFiles, path)
		}
	}
}

func saveTool(s *config.Saved, others config.Grants, name, how string) {
	delete(s.ToolAccess, name)
	if treatment(others.Tools, name) == how {
		return
	}
	if s.ToolAccess == nil {
		s.ToolAccess = map[string]string{}
	}
	s.ToolAccess[name] = how
}

func workspaceSavedCmd(d deps) *cobra.Command {
	var clear bool
	c := &cobra.Command{
		Use: "saved [DIR] [--clear]", Short: "Show what commands with --save keep for a project, or drop it", Args: cobra.MaximumNArgs(1),
		Long: "Shows the changes that `--save` keeps for the project in DIR (default: the current directory), as settings. They apply at each\n" +
			"start there and win over your own policy file. To drop one, use the opposite command with --save in a session.",
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			file, real, err := config.SavedPath(p.GlobalDir, dir)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if clear { // also a file that cannot be read
				if err := os.Remove(file); errors.Is(err, os.ErrNotExist) {
					fmt.Fprintf(w, "nothing is saved for %s\n", printable(real))
				} else if err != nil {
					return err
				} else {
					fmt.Fprintf(w, "dropped what was saved for %s; a session that runs keeps it until it ends\n", printable(real))
				}
				return nil
			}
			s, err := config.ReadSaved(p.GlobalDir, dir)
			if err != nil {
				return err
			}
			if s == nil {
				fmt.Fprintf(w, "nothing is saved for %s\n", printable(real))
				return nil
			}
			fmt.Fprintf(w, "# %s\n", printable(file))
			printLines(w, s.Lines())
			return nil
		},
	}
	c.Flags().BoolVar(&clear, "clear", false, "drop everything that was saved")
	return c
}

// showUnsaved prints the list of a session that ended under this terminal.
func showUnsaved(cmd *cobra.Command, d deps, base string, st daemon.Status) {
	p, err := d.paths()
	if err != nil || st.ID == "" {
		return
	}
	for i := 0; alive(base, st.ID); i++ { // it may still be shutting down
		if i == 40 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	printLines(cmd.ErrOrStderr(), takeUnsaved(p, st.Workdir, st.ID))
}
