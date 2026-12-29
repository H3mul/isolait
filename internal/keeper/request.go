package keeper

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/mounts"
	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/toolwire"
)

// The agent may ask the user for one port, host names, a wider network, one held folder, one file or folder of the machine, or one tool.
// The question is written here, and a yes runs the code of the typed command.

// WebTime is how long the agent gets a wider network when it does not say how long.
const WebTime = 15 * time.Minute

const maxNoes = 3 // after so many refusals the agent may not ask in this session any more

var requestWait = time.Minute // how long a question waits for the user; shorter in tests

// change is what a request would do.
type change struct {
	name  string // such as "port 3000": what the user refused is not asked again
	keeps *attach.Group
	ends  []string
	saved []string // the same change in the saved settings
	fix   string   // the command that the user can type
	title string   // what the question shows of it, when that is less
	do    func() toolwire.Result
	tool  *ToolWish     // for a tool, instead of do
	round int           // of the tool, when it was looked up
	free  bool          // the user's settings allow it without a question
	limit time.Duration // how long it holds; 0: until the session ends
}

// requests is what the user said to the agent's requests so far.
type requests struct {
	on      bool
	refused map[string]bool
	noes    int
	missed  int       // questions in a row without an answer
	away    time.Time // until then nobody is asked
}

const (
	goOn   = "Go on with other work and say what is left."
	again  = "Go on with other work, and ask again if you still need it."
	typeIt = " The user can still type: isolait %s"
)

// refusal says why nobody is asked for c, or nil. The caller holds k.mu.
func (k *Keeper) refusal(c *change) *toolwire.Result {
	var r toolwire.Result
	switch q := &k.requests; {
	case k.ended:
		r = toolwire.Refused(statusAway, "the session is ending")
	case q.refused[c.name]:
		r = toolwire.Refused(statusRefused, "the user refused %s. Do not ask again; go on without it.", c.name)
	case q.noes >= maxNoes:
		r = toolwire.Refused(statusRefused, "the user refused %d requests, so none is shown any more in this session. "+goOn+typeIt, q.noes, c.fix)
	case k.h.now().Before(q.away):
		r = toolwire.Refused(statusAway, "refused: the last question had no answer. "+notBefore(q.away.Sub(k.h.now()))+goOn+typeIt, c.fix)
	default:
		return nil
	}
	return &r
}

// notBefore says how long a pause lasts.
func notBefore(left time.Duration) string {
	return fmt.Sprintf("Nothing is asked for the next %d minutes. ", int((left+time.Minute-1)/time.Minute))
}

// request is one request of the agent. gone closes when its command has ended.
func (k *Keeper) request(a toolwire.Ask, gone <-chan struct{}) toolwire.Result {
	finish := func(decision string, r toolwire.Result) toolwire.Result {
		args := []string{a.Kind, a.Target}
		if a.RW {
			args = append(args, "--rw")
		}
		args = append(args, a.Settings...)
		if a.For > 0 {
			args = append(args, "--for", short(a.For))
		}
		k.h.log(entry{Tool: "request", Args: args, Decision: decision, Exit: r.Code})
		return r
	}
	if !k.asks.Load() {
		return toolwire.Refused(1, "requests are off in this session; `isolait whoami check` has the command for the user")
	}
	if a.For == 0 && a.Kind == "egress" {
		a.For = WebTime
	}
	if a.For != 0 {
		if err := config.CheckTime(a.For); err != nil {
			return finish("not asked", toolwire.Refused(1, "%v", err))
		} else if a.Kind == "mount" {
			return finish("not asked", toolwire.Refused(1, "a mount cannot be requested for a time; ask without --for"))
		}
	}
	how := ""
	k.mu.Lock()
	round := k.rounds[a.Target]
	if t := k.tools[a.Target]; t != nil && a.Kind == "tool" {
		how = t.how
	}
	k.mu.Unlock()
	c, r := k.h.look(a, how)
	if c == nil {
		return finish("not asked", r)
	}
	c.round = round
	if a.For > 0 { // --save is about good, so it is not shown
		how := " --for " + short(a.For)
		c.limit, c.saved, c.fix = a.For, nil, c.fix+how
		if c.title != "" {
			c.title += how
		}
	}
	if c.tool != nil {
		if r := k.toolAlready(c); r != nil {
			return finish("not asked", *r)
		}
		if c.free {
			return finish("granted by the settings", k.grantTool(c))
		}
	}
	select {
	case k.turn <- struct{}{}:
	default:
		return toolwire.Refused(statusAway, "refused: another question is waiting for the user. "+goOn)
	}
	k.mu.Lock()
	r0 := k.refusal(c)
	k.mu.Unlock()
	if r0 != nil {
		<-k.turn
		return finish("not asked", *r0)
	}
	ctx, cancel := context.WithTimeout(context.Background(), requestWait)
	go func() {
		select {
		case <-gone:
		case <-k.over:
		case <-ctx.Done():
		}
		cancel()
	}()
	q0 := attach.Question{Title: "isolait " + cmp.Or(c.title, c.fix), Keeps: c.keeps, Ends: c.ends, Saved: c.saved, SavedIn: k.h.savedIn(), Back: k.h.resumable()}
	if c.limit > 0 {
		q0.For, q0.Back = agentenv.Span(c.limit), false
	}
	ans := k.shown(ctx, q0)
	early := false // the command was ended while the question was open
	select {
	case <-gone: // nobody waits for it any more, so a yes in this moment grants nothing
		ans, early = unanswered, true
	default:
	}
	cancel()
	<-k.turn

	k.mu.Lock()
	q := &k.requests
	switch {
	case k.ended:
		ans = unanswered
	case ans == no:
		q.refused[c.name] = true
		q.noes++
		q.missed = 0
	case ans == yes:
		q.missed = 0
	case ans == unshown:
	default:
		if q.missed++; early || q.missed >= maxAway { // early: else the agent could flash questions that nobody can read
			q.away = k.h.now().Add(awayPause)
		}
	}
	paused := q.away.Sub(k.h.now())
	k.mu.Unlock()
	switch ans {
	case unshown:
		return finish("not shown", toolwire.Refused(statusAway, "the user's terminal is too small for the question, so nobody was asked."+typeIt, c.fix))
	case yes:
		var r toolwire.Result
		if c.tool != nil {
			r = k.grantTool(c)
		} else {
			r = c.do()
		}
		if r.Code == statusAway {
			return finish("changed meanwhile", r)
		}
		k.h.changed() // also after a failure: a part may have been done
		if r.Code != 0 {
			return finish("failed", r)
		}
		if c.limit > 0 {
			r.Text += ". It ends in " + agentenv.Span(c.limit) + ", at " + k.h.now().Add(c.limit).Local().Format("15:04")
		}
		return finish("granted", r)
	case no:
		return finish("refused by the user", toolwire.Refused(statusRefused, "the user refused %s. Do not ask again; go on without it.", c.name))
	}
	next := again
	if paused > 0 {
		next = notBefore(paused) + goOn
	}
	return finish("no answer", toolwire.Refused(statusAway, "refused: the user did not answer. "+next+typeIt, c.fix))
}

// look says what a request would do, or answers it without the user.
func (m *machine) look(want toolwire.Ask, how string) (*change, toolwire.Result) {
	kind, target := want.Kind, want.Target
	bad := func(format string, a ...any) (*change, toolwire.Result) {
		return nil, toolwire.Refused(1, format, a...)
	}
	check := kind
	switch kind {
	case "port", "host", "mount", "tool", "egress":
	case "write":
		check = "path"
		if !path.IsAbs(target) {
			return bad("write needs a path from the root, such as /workspaces/app/dist")
		}
	default:
		return bad("only a port, a host, egress, write, mount or a tool can be requested")
	}
	if target != clean(target, 1000) {
		return bad("that is not a name that can be shown to the user")
	}
	if kind == "tool" {
		return m.lookTool(target, want.Settings, how)
	}
	p, err := daemon.AgentPolicy(m.base, m.id)
	if err != nil {
		return bad("the session did not answer; try again")
	}
	if kind == "mount" {
		return m.lookMount(p, target, want.RW)
	}
	switch kind {
	case "host":
		return m.lookHosts(p, append([]string{target}, want.Settings...), want.For)
	case "egress":
		return m.lookLevel(p, target, want.For)
	}
	a, err := p.Check(check, target, false)
	if err != nil {
		return bad("%v", err)
	}
	switch {
	case a.Granted && a.Request == "":
		return nil, toolwire.Result{Text: "granted already: " + a.Why}
	case a.Request == "" && a.Fix == "":
		return bad("%s: %s. No command would grant it", a.Target, a.Why)
	case a.Request == "":
		return bad("%s: %s. This cannot be requested; tell the user what you need and why. They can type: isolait %s", a.Target, a.Why, a.Fix)
	}
	c := &change{fix: a.Fix}
	switch kind {
	case "port":
		c.name = "port " + a.Target
		c.ends = []string{"the agent can reach port " + a.Target + " of this machine"}
		c.saved = m.hooks.Saved("port", a.Target)
		c.do = func() toolwire.Result {
			if _, err := daemon.AllowPortsFor(m.base, m.id, a.Target, want.For); err != nil {
				return m.failed(c, err)
			}
			return toolwire.Result{Text: "granted: port " + a.Target + " is open; connect to 127.0.0.1"}
		}
	case "write":
		if !slices.ContainsFunc(p.Mounts, func(mt agentenv.Mount) bool {
			return slices.ContainsFunc(mt.Held, func(h string) bool { return mt.Path+"/"+h == a.Target })
		}) {
			return bad("%s is part of a folder that can only be let out as a whole: isolait %s", a.Target, a.Request)
		}
		w, err := daemon.SetWrite(m.base, m.id, true, a.Target, "", false)
		if err != nil || w.Ask == nil {
			return bad("the folder could not be looked at; try again")
		}
		if w.Busy {
			return bad("a program in the sandbox uses %s or works in it, so nobody was asked. End it, or leave the folder, then ask again", a.Target)
		}
		ask := *w.Ask
		c.name = "write " + a.Target
		st, err := daemon.Query(m.base, m.id)
		if err != nil {
			return bad("the session did not answer; try again")
		}
		c.keeps, c.ends = WriteGroups(HostPath(st.Mounts, a.Target, m.hooks.Home), ask.Added, ask.Replaced, ask.Deleted)
		c.saved = m.hooks.Saved("write", a.Target)
		c.do = func() toolwire.Result {
			w, err := daemon.SetWriteFor(m.base, m.id, true, a.Target, ask.ID, false, want.For)
			switch {
			case err != nil:
				return m.failed(c, err)
			case w.Ask != nil:
				return toolwire.Refused(statusAway, "the user agreed, but the folder changed after they were asked, so nothing was let out. Stop writing there and ask again")
			}
			return toolwire.Result{Text: "granted: " + a.Target + " is the folder on the user's disk now"}
		}
	}
	return c, toolwire.Result{}
}

// lookMount is look for a file or folder of the machine, which the agent names by its path there.
func (m *machine) lookMount(p agentenv.Policy, target string, rw bool) (*change, toolwire.Result) {
	refused := func(format string, a ...any) (*change, toolwire.Result) {
		return nil, toolwire.Refused(1, format, a...)
	}
	if !path.IsAbs(target) {
		return refused("mount needs a path from the root, as it is on the user's machine")
	}
	st, err := daemon.Query(m.base, m.id)
	if err != nil {
		return refused("the session did not answer; try again")
	}
	target = OnMachine(st.Mounts, target)
	src, err := mounts.Requestable(target, m.hooks.Home, m.hooks.Own, profile.LooksLikeCredential)
	if err != nil || src.Path != clean(src.Path, 1000) {
		return refused("%s cannot be requested: it is not there, or only the user can choose to mount it. Tell them what you need and why; they can type: isolait mount %s", target, agentenv.Quote(target))
	}
	switch {
	case rw && !src.Dir:
		return refused("a single file is mounted read-only; ask without --rw, or for its folder")
	case rw && src.Windows:
		return refused("a folder of Windows can be requested read-only only; ask without --rw")
	}
	var now *daemon.MountInfo // the mount of this very folder, when it is to become writable
	for _, w := range st.Mounts {
		rel, err := filepath.Rel(w.Src, src.Path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			continue
		}
		at := filepath.Join(w.Path, rel)
		if rw && w.Mode == "ro" {
			if rel == "." && now == nil {
				now = &w
			}
			continue // a folder in it can be a mount of its own
		}
		return nil, toolwire.Result{Text: "granted already: it is " + at}
	}
	if now != nil {
		return m.writableMount(*now, src), toolwire.Result{}
	}
	name, as := mounts.NameFor(src.Path), ""
	for n := 2; slices.ContainsFunc(p.Mounts, func(mt agentenv.Mount) bool { return mt.Path == "/workspaces/"+name }); n++ {
		as = fmt.Sprintf("%.60s-%d", mounts.NameFor(src.Path), n)
		name = as
	}
	how, shown := "--ro ", src.Path
	if rw {
		how = "--rw "
	}
	if src.Dir {
		shown += "/"
	}
	if as != "" {
		how += "--as " + as + " "
	}
	mount := config.Mount{Path: src.Path, RO: !rw, As: as}
	keeps, ends := mountGroups(Tilde(src.Path, m.hooks.Home), rw)
	c := &change{keeps: keeps, ends: ends, fix: "mount " + how + agentenv.Quote(shown), saved: m.hooks.SavedMount(mount)}
	c.name = strings.TrimSuffix("mount "+strings.TrimPrefix(how, "--ro "), " ") + " " + src.Path
	c.do = func() toolwire.Result {
		mi, err := m.hooks.Mount(mount, src.Same, "")
		if err != nil {
			return m.failed(c, err)
		}
		return toolwire.Result{Text: "granted: it is " + mi.Path + " now"}
	}
	return c, toolwire.Result{}
}

// OnMachine is the path on the machine for one that the agent sees, below /workspaces.
func OnMachine(ms []daemon.MountInfo, p string) string {
	for _, w := range ms {
		if rel, ok := strings.CutPrefix(path.Clean(p)+"/", w.Path+"/"); ok {
			return filepath.Join(w.Src, rel)
		}
	}
	return p
}

// writableMount is the change that makes the read-only mount w writable, whose folder is src.
func (m *machine) writableMount(w daemon.MountInfo, src mounts.Source) *change {
	mount := config.Mount{Path: src.Path}
	how := "mount --rw "
	if name := strings.TrimPrefix(w.Path, "/workspaces/"); name != mounts.NameFor(src.Path) {
		mount.As = name
		how += "--as " + name + " "
	}
	keeps, ends := mountGroups(Tilde(src.Path, m.hooks.Home), true)
	c := &change{name: how + src.Path, fix: how + agentenv.Quote(src.Path+"/"), keeps: keeps, ends: append(ends, "it is mounted read-only now"), saved: m.hooks.SavedMount(mount)}
	c.do = func() toolwire.Result {
		_, err := m.hooks.Mount(mount, src.Same, "ro")
		if err == nil {
			return toolwire.Result{Text: "granted: " + w.Path + " is writable now; a program that is in there already has to enter it again"}
		}
		st, e := daemon.Query(m.base, m.id)
		is, e2 := mounts.Requestable(src.Path, m.hooks.Home, m.hooks.Own, profile.LooksLikeCredential)
		if e == nil && (e2 != nil || is.Same != src.Same || !slices.ContainsFunc(st.Mounts, func(x daemon.MountInfo) bool { return x.Path == w.Path && x.Src == w.Src && x.Mode == w.Mode })) {
			return toolwire.Refused(statusAway, "the user agreed, but the mount or its folder was changed after they were asked, so nothing was done. Look with isolait whoami, and ask again if you still need it")
		}
		return m.failed(c, err)
	}
	return c
}

// failed is for a yes that could not be carried out. The reason can name things of the host, so it is for the user only.
func (m *machine) failed(c *change, err error) toolwire.Result {
	fmt.Fprintf(os.Stderr, "%s was approved and failed: %v\n", c.name, err)
	text := "the user agreed to %s, but it failed."
	if strings.HasPrefix(c.name, "write ") {
		text += " A program in the sandbox may still use the folder: end it, then ask again."
	}
	return toolwire.Refused(1, text+typeIt, c.name, c.fix)
}
