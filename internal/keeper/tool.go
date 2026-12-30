package keeper

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/mounts"
	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/sandbox"
	"github.com/H3mul/isolait/internal/toolwire"
)

// ToolWish is a tool that the agent asked for, looked up in the user's settings.
type ToolWish struct {
	Tool  config.SecretTool
	Draft *config.ToolDraft // the new definition; nil when it is known as it is
	Lines []string          // the definition that holds with it
	How   string            // the treatment that `allow tool` gives
	Known bool
	Off   bool // the settings turn it off
	Saved []string
}

// refusal is an error whose text the agent may read.
type refusal struct{ error }

// Tilde shortens a path below the home.
func Tilde(path, home string) string {
	if rest, ok := strings.CutPrefix(path, home+"/"); ok && home != "" {
		return "~/" + rest
	}
	return path
}

// HostPath is where a path of the sandbox is on the host, for the user to read.
func HostPath(ms []daemon.MountInfo, at, home string) string {
	for _, m := range ms {
		if rel, err := filepath.Rel(m.Path, at); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
			return Tilde(filepath.Join(m.Src, rel), home)
		}
	}
	return at
}

// WriteGroups is what letting out a held folder changes.
func WriteGroups(host string, added, replaced, deleted int) (*attach.Group, []string) {
	return &attach.Group{Where: host, Lines: []string{fmt.Sprintf("%d files added, %d replaced, %d deleted", added, replaced, deleted)}}, []string{"the agent can write there"}
}

func mountGroups(host string, rw bool) (*attach.Group, []string) {
	if !rw {
		return nil, []string{"the agent can read it"}
	}
	return &attach.Group{Where: host, Lines: []string{"what the agent changes there stays"}}, []string{"the agent can write there"}
}

// useLines say what a treatment lets the agent do. what is the tool's name or its program.
func useLines(t config.SecretTool, how, what string) []string {
	if t.Engine == config.DockerOff {
		t.Engine = ""
		return append(useLines(t, how, what), config.RootWarning)
	}
	switch how {
	case config.ToolDirect:
		return []string{"the agent gets " + what + " and your login for it, and can keep the login"}
	case config.ToolNoAsk:
		return []string{"the agent can use " + what + " without a question"}
	case config.ToolAlways:
		return []string{"the agent can use " + what + "; you are asked for each command"}
	}
	s, or := "the agent can use "+what, ", until "
	if t.Idle > 0 {
		s, or = s+or+short(t.Idle)+" without use", " or "
	}
	if t.Max > 0 {
		s += or + short(t.Max)
	}
	return []string{s}
}

func short(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// program finds the tool as its sandbox will, and what of the machine that sandbox can read because of it.
func program(name, home string, own []string) (path string, roots []string, err error) {
	deny, err := mounts.NewDenyList([]string{home}, own)
	if err != nil {
		return "", nil, err
	}
	b, err := sandbox.ResolveBinaries(sandbox.BinOptions{Agent: name, HostPath: os.Getenv("PATH"), Home: home, Deny: deny.CheckPath})
	if err != nil {
		return "", nil, fmt.Errorf("the program %s cannot be used: %w", name, err)
	}
	for _, r := range b.Roots {
		if r == home || strings.HasPrefix(home, strings.TrimRight(r, "/")+"/") {
			return "", nil, fmt.Errorf("the program %s is directly in the home, which would come with it; it has to be in a folder of its own", name)
		}
	}
	return b.Argv0, b.Roots, nil
}

// ToolGroups is what allowing a tool changes. draft is nil when its definition stays.
func ToolGroups(w ToolWish, home string, own []string) (*attach.Group, []string, error) {
	path, roots, err := program(w.Tool.Name, home, own)
	if err != nil {
		return nil, nil, err
	}
	var keeps *attach.Group
	what := w.Tool.Name
	if w.Draft != nil {
		keeps = &attach.Group{Scope: "every project", Where: Tilde(w.Draft.File, home), Lines: w.Draft.Diff}
		what = Tilde(path, home)
	}
	ends := useLines(w.Tool, w.How, what)
	if w.Draft == nil { // what it may use was decided before, maybe in another project
		for _, l := range w.Lines {
			if strings.HasPrefix(l, "files ") || strings.HasPrefix(l, "egress_") {
				ends = append(ends, l)
			}
		}
	}
	for _, r := range roots {
		if fi, err := os.Stat(r); err == nil && fi.IsDir() {
			ends = append(ends, "the tool can read "+Tilde(r, home)+"/")
		}
	}
	for _, f := range w.Tool.Files {
		at := filepath.Join(home, f)
		switch real, err := filepath.EvalSymlinks(at); {
		case err != nil:
			ends = append(ends, "~/"+f+" is not there")
		case real != at:
			ends = append(ends, "~/"+f+" is a link to "+Tilde(real, home))
		}
	}
	if w.Draft != nil {
		for _, v := range sortedValues(w.Tool.SecretEnv) {
			ends = append(ends, "runs on this machine: "+v)
		}
	}
	return keeps, ends, nil
}

func sortedValues(m map[string]string) (out []string) {
	for _, v := range m {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// lookTool is look for a tool, with settings for its definition or without.
func (m *machine) lookTool(name string, settings []string, how string) (*change, toolwire.Result) {
	bad := func(format string, a ...any) (*change, toolwire.Result) {
		return nil, toolwire.Refused(1, format, a...)
	}
	if !config.ValidToolName(name) {
		return bad("that is not the name of a tool")
	}
	w, err := m.hooks.Tool(name, settings, how)
	if err != nil {
		if r := (refusal{}); errors.As(err, &r) {
			return bad("%s cannot be requested like this: %v", name, r.error)
		}
		fmt.Fprintf(os.Stderr, "a request for the tool %s: %v\n", name, err)
		return bad("the user's settings for %s cannot be used; the user sees why with: isolait allow tool %s", name, name)
	}
	fix := "allow tool " + name
	for _, s := range settings {
		fix += " " + agentenv.Quote(s)
	}
	c := &change{name: "tool " + name, title: "allow tool " + name, fix: fix, tool: &w, saved: w.Saved}
	switch {
	case w.Off:
		return c, toolwire.Result{} // toolAlready answers it: the user may have allowed it in this session by hand
	case w.Draft == nil && !w.Known:
		return bad("isolait does not know the tool %s. A request can define it: isolait request tool %s 'KEY = VALUE' ..., see %s", name, name, agentenv.Dir+"/REQUESTS.md")
	case w.Draft != nil:
		c.name += " with " + strings.Join(w.Draft.Diff, " ") // another definition may be asked for after a no
	case w.How == config.ToolNoAsk || w.How == config.ToolAlways:
		c.free = true
	}
	if w.How == config.ToolDirect {
		c.title += " --direct"
	}
	if c.keeps, c.ends, err = ToolGroups(w, m.hooks.Home, m.hooks.Own); err != nil {
		fmt.Fprintf(os.Stderr, "a request for the tool %s: %v\n", name, err)
		return bad("the program %s is not installed on the user's machine, or cannot be used from where it is; tell the user", name)
	}
	return c, toolwire.Result{}
}

// toolAlready answers a request for a tool that needs no question, or gets none.
func (k *Keeper) toolAlready(c *change) *toolwire.Result {
	k.mu.Lock()
	defer k.mu.Unlock()
	name := c.tool.Tool.Name
	var r toolwire.Result
	switch t := k.tools[name]; {
	case k.off[name], c.tool.Off && (t == nil || c.tool.Draft != nil):
		r = toolwire.Refused(statusRefused, "the user turned the tool %s off. Do not ask for it; go on without it", name)
	case t != nil && t.denied && c.tool.Draft == nil:
		r = toolwire.Refused(statusRefused, "the user refused %s. Do not ask again; go on without it", name)
	case t != nil && c.tool.Draft == nil:
		r = toolwire.Result{Text: "granted already: run " + name + " as usual; the user may be asked first"}
		if !t.limit.until.IsZero() {
			r.Text += ". It is allowed " + agentenv.Timed{Until: t.limit.until}.When(k.h.now())
		}
	default:
		return nil
	}
	return &r
}

// grantTool carries out a request for a tool: everything is tried before the definition is written.
func (k *Keeper) grantTool(c *change) toolwire.Result {
	w := c.tool
	name := w.Tool.Name
	fail := func(what string, err error) toolwire.Result {
		fmt.Fprintf(os.Stderr, "%s was approved and failed: %s: %v\n", c.name, what, err)
		return toolwire.Refused(1, "%s cannot be used, so nothing was changed: %s", name, what)
	}
	changed := toolwire.Refused(statusAway, "the user agreed, but changed %s after they were asked, so nothing was done. Look with: isolait whoami check tool %s", name, name)
	k.mu.Lock()
	late := w.Draft != nil && k.rounds[name] != c.round // before anything is written; without a definition setIf looks
	k.mu.Unlock()
	if late {
		return changed
	}
	var env []string
	if w.Draft != nil {
		if err := k.h.try(w.Tool); err != nil {
			return fail(err.Error(), err)
		}
		var err error
		if env, err = k.h.secret(w.Tool); err != nil {
			return fail("a command of secret_env failed or printed nothing; the user can try it in a terminal", err)
		}
		if err := k.h.write(w.Draft); errors.Is(err, config.ErrToolChanged) {
			return toolwire.Refused(statusAway, "the user agreed, but the definition of %s changed after they were asked, so nothing was written. Ask again", name)
		} else if err != nil {
			return fail("its definition could not be written", err)
		}
	}
	if _, err := k.allowFor(w.Tool, w.How, c.limit, c.round); errors.Is(err, errChanged) && w.Draft == nil {
		return changed
	} else if err != nil {
		fmt.Fprintf(os.Stderr, "%s was approved and failed: %v\n", c.name, err)
		more := ""
		if w.Draft != nil {
			more = " Its definition was written."
		}
		return toolwire.Refused(1, "the user agreed to %s, but it could not be allowed.%s"+typeIt, name, more, "allow tool "+name)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if t := k.tools[name]; t != nil && w.How == config.ToolAsk && k.rounds[name] == c.round+1 {
		k.answer(t, yes)
		t.env = env
	}
	text := "granted: run " + name + " as usual"
	if w.How == config.ToolAlways {
		text += "; the user is asked for each command"
	}
	return toolwire.Result{Text: text}
}

// missedHosts tells the agent which hosts a tool that failed could not reach.
func (k *Keeper) missedHosts(t config.SecretTool, hosts []string) string {
	hosts = slices.DeleteFunc(hosts, func(h string) bool { _, err := netd.ParseRule(h); return err != nil })
	if len(hosts) == 0 {
		return ""
	}
	hosts = hosts[:min(len(hosts), 5)]
	all := slices.Clone(t.Allow)
	for _, h := range hosts {
		if !slices.Contains(all, h) {
			all = append(all, h)
		}
	}
	verb, who := "allow", "The user can add it"
	if k.asks.Load() {
		verb, who = "request", "If it belongs to the tool, ask the user to add it"
	}
	return fmt.Sprintf("%s was not let to %s. %s: isolait %s tool %s %s", t.Name, strings.Join(hosts, ", "), who, verb, t.Name, agentenv.Quote(config.Line("egress_allow", all)))
}

// Try says whether a tool could start with its definition. It runs nothing.
func Try(t config.SecretTool, home string, own []string) error {
	if _, _, err := program(t.Name, home, own); err != nil {
		return err
	}
	for _, f := range t.Files {
		at := filepath.Join(home, f)
		in, err := os.Open(at)
		if err != nil {
			return fmt.Errorf("~/%s cannot be read", f)
		}
		fi, err := in.Stat()
		in.Close()
		if err != nil || !fi.Mode().IsRegular() {
			return fmt.Errorf("~/%s is not a file", f)
		}
	}
	if _, err := engineOf(t, nil); err != nil {
		return err
	}
	_, err := sshAgent(t)
	return err
}

func (m *machine) try(t config.SecretTool) error   { return Try(t, m.hooks.Home, m.hooks.Own) }
func (m *machine) write(d *config.ToolDraft) error { return d.Write() }
func (m *machine) known() (names, off []string)    { return m.hooks.Known() }
func (m *machine) resumable() bool                 { return !m.hooks.Throwaway }
func (m *machine) savedIn() string                 { return m.hooks.SavedIn }

// Refusal marks an error of the settings in a request as one that the agent may read.
func Refusal(err error) error { return refusal{err} }

func (b toolbox) refusedHosts(since time.Time) (out []string) {
	st, err := daemon.Query(b.base, b.id)
	if err != nil {
		return nil
	}
	for _, r := range st.Refusals {
		if !r.Last.Before(since) && !slices.Contains(out, r.What) {
			out = append(out, r.What)
		}
	}
	return out
}
