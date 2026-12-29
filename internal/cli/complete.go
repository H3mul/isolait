package cli

import (
	"cmp"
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
	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/relay"
	"github.com/H3mul/isolait/internal/trust"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// What the arguments and flags of the commands can be, for the suggestions of the shell (isolait completion) and of the
// leader prompt. A function only reads, and gives nothing when it cannot find out.

// names gives the possible values of the argument after args, each with what it is after a tab.
type names func(cmd *cobra.Command, args []string) []string

const completeWithin = time.Second // later, nobody waits for a suggestion

// argNames has what the arguments of each command are; files and dirs are for the shell to list.
func argNames(d deps) map[string]names {
	sid, prof := first(d.sessions), first(d.profiles)
	return map[string]names{
		"attach": sid, "status": sid, "stop": sid, "egress status": sid, "egress log": sid, "egress suggest": sid, "reload-config": sid,
		"unmount": first(d.mounted), "deny port": first(d.openPorts), "allow port": none,
		"allow egress": d.egressToAllow, "deny egress": d.egressToDeny,
		"allow tool": first(d.toolsToAllow), "deny tool": first(d.toolsNow), "approve": first(d.toolsToApprove),
		"allow write": first(d.guarded), "deny write": first(d.opened),
		"profile show": prof, "profile path": prof, "profile edit": prof, "profile delete": prof, "profile diff": prof,
		"profile push": prof, "profile pull": prof, "profile reset": prof, "profile setup": prof, "profile create": none,
		"workspace restore": d.snapshots,
		"mount":             files,
		"review":            dirs, "trust": dirs, "workspace edit": dirs, "workspace forget": dirs, "workspace snapshots": dirs, "workspace saved": dirs,
	}
}

// flagNames has the same for flags; the flag --sid of every command is that of the root.
func flagNames(d deps) map[string]names {
	levels := func(*cobra.Command, []string) []string {
		return append(slices.Clone(egressLevels), "learn\tinternet, and a recording of what was used")
	}
	times := fixed("5m", "15m", "1h")
	return map[string]names{
		" --sid":          d.sessions,
		"start --profile": d.profiles, "profile create --from": d.profiles, "profile push --prefer": fixed("declared", "live"),
		"start --egress": levels, "start --egress-provider": d.providers, "start --egress-allow": none, "start --egress-deny": none, "start --env": none,
		"egress suggest --for": fixed("tool", "safe"),
		"allow egress --for":   times, "allow port --for": times, "allow write --for": times, "allow tool --for": times, "request --for": times,
		"mount --as": none, "profile reset --keep": none,
		"start --egress-record": files, "workspace restore --project": dirs,
	}
}

var egressLevels = []string{
	string(netd.LevelTool) + "\tthe hosts of the providers",
	string(netd.LevelSafe) + "\tand package registries and the like",
	string(netd.LevelInternet) + "\tevery public address",
	string(netd.LevelLan) + "\tand the local network",
}

func none(*cobra.Command, []string) []string { return nil }

func fixed(v ...string) names { return func(*cobra.Command, []string) []string { return v } }

// first is for a command that takes one name.
func first(f names) names {
	return func(cmd *cobra.Command, args []string) []string {
		if len(args) > 0 {
			return nil
		}
		return f(cmd, args)
	}
}

// These two are told apart from names by what they give.
const listFiles, listDirs = "\x00files", "\x00dirs"

func files(_ *cobra.Command, args []string) []string {
	if len(args) > 0 {
		return nil
	}
	return []string{listFiles}
}
func dirs(_ *cobra.Command, args []string) []string {
	if len(args) > 0 {
		return nil
	}
	return []string{listDirs}
}

// find asks f, for as long as somebody waits.
func (f names) find(cmd *cobra.Command, args []string) []string {
	got := make(chan []string, 1)
	go func() { got <- f(cmd, args) }()
	select {
	case v := <-got:
		return slices.DeleteFunc(v, func(s string) bool {
			word, _, _ := strings.Cut(s, "\t")
			return word != listFiles && word != listDirs && printable(word) != word
		})
	case <-time.After(completeWithin):
		return nil
	}
}

// addNames tells cobra what it asks for the shell.
func addNames(root *cobra.Command, d deps) {
	forShell := func(f names) cobra.CompletionFunc {
		return func(cmd *cobra.Command, args []string, part string) ([]string, cobra.ShellCompDirective) {
			v := f.find(cmd, args)
			switch {
			case slices.Contains(v, listFiles):
				return nil, cobra.ShellCompDirectiveDefault
			case slices.Contains(v, listDirs):
				return nil, cobra.ShellCompDirectiveFilterDirs
			}
			v = slices.DeleteFunc(v, func(s string) bool { return !strings.HasPrefix(s, part) })
			how := cobra.ShellCompDirectiveNoFileComp
			if len(v) > 0 && !slices.ContainsFunc(v, func(s string) bool { w, _, _ := strings.Cut(s, "\t"); return !strings.HasSuffix(w, ":") }) {
				how |= cobra.ShellCompDirectiveNoSpace // host: goes on
			}
			for i, s := range v {
				if w, about, ok := strings.Cut(s, "\t"); ok {
					v[i] = w + "\t" + printable(about)
				}
			}
			return v, how
		}
	}
	for at, f := range argNames(d) {
		if cmd := command(root, at); cmd != nil {
			cmd.ValidArgsFunction = forShell(f)
		}
	}
	for at, f := range flagNames(d) {
		where, flag, _ := strings.Cut(at, " --")
		if cmd := command(root, where); cmd != nil && !d.prompt { // cobra never forgets a flag, and the prompt makes new ones for each line
			cmd.RegisterFlagCompletionFunc(flag, forShell(f))
		}
	}
}

// command finds a command by its path below the root, or gives nil.
func command(root *cobra.Command, at string) *cobra.Command {
	cmd, rest, err := root.Find(strings.Fields(at))
	if err != nil || len(rest) > 0 {
		return nil
	}
	return cmd
}

// status is the session that the command is for, which may be the zero one.
func (d deps) status(cmd *cobra.Command) daemon.Status {
	base, id, err := target(cmd, d, nil)
	if err != nil {
		return daemon.Status{}
	}
	st, _ := daemon.Query(base, id)
	return st
}

func (d deps) sessions(cmd *cobra.Command, _ []string) (out []string) {
	if cmd.Name() == "resume" {
		return d.endedSessions()
	}
	base, err := d.runtime()
	if err != nil {
		return nil
	}
	home, _ := os.UserHomeDir()
	es, _ := daemon.List(base)
	for _, e := range es {
		about := ""
		if e.Status != nil {
			about = keeper.Tilde(e.Status.Workdir, home)
		}
		out = append(out, e.ID+"\t"+about)
	}
	return out
}

func (d deps) endedSessions() (out []string) {
	p, err := d.paths()
	if err != nil {
		return nil
	}
	base, err := d.runtime()
	if err != nil {
		return nil
	}
	home, _ := os.UserHomeDir()
	all, _, _ := endedSessions(p, base)
	for _, e := range all {
		if e.why == "" {
			out = append(out, e.id+"\t"+keeper.Tilde(e.Workdir, home)+", "+ago(time.Since(e.last)))
		}
	}
	return out
}

func (d deps) mounted(cmd *cobra.Command, _ []string) (out []string) {
	st := d.status(cmd)
	home, _ := os.UserHomeDir()
	for _, m := range st.Mounts {
		if name := strings.TrimPrefix(m.Path, "/workspaces/"); name != mounts.NameFor(st.Workdir) {
			out = append(out, name+"\t"+keeper.Tilde(m.Src, home))
		}
	}
	return out
}

func (d deps) openPorts(cmd *cobra.Command, _ []string) []string {
	return intsToStrings(d.status(cmd).Ports)
}

func (d deps) providers(*cobra.Command, []string) (out []string) {
	p, err := d.paths()
	if err != nil {
		return nil
	}
	cat, err := config.LoadCatalog(p)
	if err != nil {
		return nil
	}
	for _, n := range cat.Names() {
		pr, _ := cat.Lookup(n)
		out = append(out, n+"\t"+pr.Description)
	}
	return out
}

func (d deps) egressToAllow(cmd *cobra.Command, args []string) []string {
	return slices.Concat(egressLevels, []string{"host:\ta host name", "cidr:\tan address or a range"}, d.providers(cmd, args))
}

func (d deps) egressToDeny(cmd *cobra.Command, _ []string) (out []string) {
	e := d.status(cmd).Egress
	for _, a := range e.Allow {
		if r, err := netd.ParseRule(a); err == nil && r.IsName() {
			out = append(out, "host:"+a)
		} else {
			out = append(out, "cidr:"+a)
		}
	}
	for _, p := range e.Providers {
		out = append(out, p.Name+"\tthe hosts of this provider")
	}
	if e.Level != "" && e.Level != string(netd.LevelTool) {
		out = append(out, e.Level+"\tone level down")
	}
	return out
}

func (d deps) toolsToAllow(cmd *cobra.Command, _ []string) []string {
	p, err := d.paths()
	if err != nil {
		return nil
	}
	wd, _ := os.Getwd()
	res, err := config.Load(p, cmp.Or(d.status(cmd).Workdir, wd), config.Layer{}, trust.Open(p.StateDir))
	if err != nil {
		return nil
	}
	tools, _, _, _ := res.SecretTools()
	return slices.Sorted(maps.Keys(tools))
}

func (d deps) toolsNow(cmd *cobra.Command, _ []string) (out []string) {
	for _, t := range d.status(cmd).Tools {
		out = append(out, t.Name+"\t"+t.How)
	}
	return out
}

func (d deps) toolsToApprove(cmd *cobra.Command, args []string) []string {
	return append(d.toolsNow(cmd, args), "request\tthe open question of the agent")
}

// relative gives paths of the sandbox as the user can type them: below the session's folder without its name.
func relative(st daemon.Status, about string, paths []string) (out []string) {
	for _, p := range paths {
		out = append(out, strings.TrimPrefix(p, "/workspaces/"+mounts.NameFor(st.Workdir)+"/")+"\t"+about)
	}
	return out
}

func (d deps) guarded(cmd *cobra.Command, _ []string) []string {
	st := d.status(cmd)
	return append(relative(st, "held: its content stays in the sandbox", st.Guard.Held), relative(st, "read-only", st.Guard.Guarded)...)
}

func (d deps) opened(cmd *cobra.Command, _ []string) []string {
	st := d.status(cmd)
	return relative(st, "opened", st.Guard.Opened)
}

func (d deps) profiles(*cobra.Command, []string) []string {
	p, err := d.paths()
	if err != nil {
		return nil
	}
	return profileNames(p)
}

// profileNames are the profiles that have a declared or a live part, and the default one.
func profileNames(p config.Paths) []string {
	found := map[string]bool{profile.Default: true}
	for _, dir := range []string{filepath.Join(p.GlobalDir, "profiles"), filepath.Join(p.StateDir, "profiles")} {
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			if e.IsDir() && profile.ValidName(e.Name()) == nil {
				found[e.Name()] = true
			}
		}
	}
	return sortedKeys(found)
}

func (d deps) snapshots(cmd *cobra.Command, args []string) (out []string) {
	if len(args) == 1 {
		return []string{listDirs}
	}
	p, err := d.paths()
	if err != nil || len(args) > 1 {
		return nil
	}
	project, _ := cmd.Flags().GetString("project")
	s, err := snapshotStore(p, project)
	if err != nil {
		return nil
	}
	l, _ := s.Snapshots()
	for _, x := range l {
		out = append(out, x.ID+"\t"+x.Taken.Local().Format("2006-01-02 15:04"))
	}
	return out
}

// suggester gives the leader prompt of a session its suggestions, from the same commands. It does not go through cobra's
// own command for the shell, which writes its errors to the terminal, over the agent.
func suggester(d deps, id string) func(line string) []relay.Suggestion {
	d.prompt = true
	return func(line string) []relay.Suggestion {
		got := make(chan []relay.Suggestion, 1)
		go func() { got <- suggest(d, id, line) }()
		select {
		case s := <-got:
			return s
		case <-time.After(completeWithin): // a folder on a machine that does not answer
			return nil
		}
	}
}

func suggest(d deps, id, line string) (out []relay.Suggestion) {
	words, at, err := split(line)
	if err != nil {
		return nil // within a quote
	}
	head, raw := line[:at], line[at:]
	if raw != "" {
		words = words[:len(words)-1]
	}
	if len(words) > 0 && words[0] == "isolait" {
		words = words[1:]
	}
	add := func(word, about string) {
		out = append(out, relay.Suggestion{Line: head + escaped(word), Word: word, About: about})
	}
	root := rootWith(d)
	cmd, rest, err := root.Find(words)
	if err != nil || cmd == root && len(rest) > 0 || len(words) > 0 && notInPrompt[words[0]] || strings.TrimSpace(line) == "" {
		return nil
	}
	if cmd.HasSubCommands() && len(rest) == 0 && !strings.HasPrefix(raw, "-") {
		for _, c := range cmd.Commands() {
			if c.IsAvailableCommand() && !(cmd == root && notInPrompt[c.Name()]) {
				add(c.Name(), c.Short)
			}
		}
		return out
	}
	var v []string
	if flag := waits(cmd, rest); flag != "" {
		f := flagNames(d)[strings.TrimPrefix(cmd.CommandPath(), "isolait ")+" --"+flag]
		if f == nil {
			return nil
		}
		v = f.find(cmd, nil)
	} else if strings.HasPrefix(raw, "-") {
		cmd.Flags().VisitAll(func(f *pflag.Flag) {
			if !f.Hidden {
				add("--"+f.Name, f.Usage)
			}
		})
		return out
	} else {
		f := argNames(d)[strings.TrimPrefix(cmd.CommandPath(), "isolait ")]
		if f == nil || cmd.ParseFlags(append(slices.Clone(rest), "--sid", id)) != nil {
			return nil
		}
		v = f.find(cmd, cmd.Flags().Args())
	}
	for _, s := range v {
		switch word, about, _ := strings.Cut(s, "\t"); word {
		case listFiles, listDirs:
			out = append(out, paths(head, raw, word == listDirs)...)
		default:
			add(word, about)
		}
	}
	return out
}

// waits names the flag whose value is the next word.
func waits(cmd *cobra.Command, args []string) string {
	if len(args) == 0 {
		return ""
	}
	name, ok := strings.CutPrefix(args[len(args)-1], "--")
	if f := cmd.Flags().Lookup(name); ok && f != nil && f.NoOptDefVal == "" {
		return name
	}
	return ""
}

const maxPaths = 200

// paths lists what is in the folder that the user has typed so far, as raw, the last word of the line.
func paths(head, raw string, onlyDirs bool) (out []relay.Suggestion) {
	typed := raw[:strings.LastIndexByte(raw, '/')+1]
	part := strings.ToLower(strings.ReplaceAll(raw[len(typed):], `\`, ""))
	dir := "."
	if typed != "" {
		w, err := tokenize(typed)
		if err != nil || len(w) != 1 {
			return nil
		}
		dir = w[0]
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		name := e.Name()
		if !strings.HasPrefix(strings.ToLower(name), part) || strings.HasPrefix(name, ".") && !strings.HasPrefix(part, ".") || len(out) == maxPaths {
			continue
		}
		isDir := e.IsDir()
		if e.Type()&os.ModeSymlink != 0 {
			fi, err := os.Stat(path.Join(dir, name))
			isDir = err == nil && fi.IsDir()
		}
		word := escaped(name)
		if isDir {
			word, name = word+"/", name+"/"
		} else if onlyDirs {
			continue
		}
		out = append(out, relay.Suggestion{Line: head + typed + word, Word: name})
	}
	return out
}

// escaped is a word as tokenize reads it back.
func escaped(word string) string {
	var b strings.Builder
	for i, r := range word {
		if strings.ContainsRune(" \t'\"\\", r) || i == 0 && r == '~' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
