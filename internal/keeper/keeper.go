// Package keeper is the process on the host that takes what the agent asks the user for: a change of the session, or a
// secret tool. For a tool it gets the secret, runs the tool in a sandbox of its own and forgets everything when the tool
// locks. It runs outside the sandbox and the daemon's namespaces, because the user's keyring and SSH agent want to see the
// user. It starts with the session, or, when requests are off, when the user first allows a tool.
package keeper

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/toolwire"
)

// Exit statuses of a stand-in that ran nothing.
const (
	statusRefused = 77 // EX_NOPERM: the user or the list of refused words said no
	statusAway    = 75 // EX_TEMPFAIL: the user did not answer
)

const (
	awayPause = 5 * time.Minute // for so long nobody is asked, once the user seems to be away
	maxAway   = 20              // questions in a row that nobody answered, before there is a pause after each
	maxRuns   = 32              // commands at the same time in one session
)

// box is a tool's sandbox.
type box interface {
	run(r toolwire.Request, files []*os.File, sig <-chan os.Signal, stop <-chan struct{}) (toolwire.Result, error)
	refusedHosts(since time.Time) []string // what its network refused
	alive() bool                           // a container engine can end by itself
	close()
}

// host is what the keeper needs from the machine; tests have their own.
type host interface {
	now() time.Time
	ask(ctx context.Context, q attach.Question) answer
	secret(t config.SecretTool) (env []string, err error)
	workspaces() (daemon.ToolBase, error)
	open(t config.SecretTool, env []string, base daemon.ToolBase) (box, error)
	direct(t config.SecretTool, env []string) (undo func(), err error)
	standIn(name string) error // puts the stand-in where the agent finds it
	noStandIn(name string)
	log(entry)
	look(a toolwire.Ask, how string) (*change, toolwire.Result) // how a tool is allowed now, or ""; nil: the result answers it
	resumable() bool                                            // what a yes changes comes back when the user resumes the session
	savedIn() string                                            // where --save writes
	changed()                                                   // a request was granted
	try(t config.SecretTool) error                              // whether the tool could start; it runs nothing
	write(d *config.ToolDraft) error
	known() (names, off []string) // the tools with a definition, and those that the settings turn off
}

type tool struct {
	def config.SecretTool
	how string

	granted     bool // the user said yes, and the time is not over
	since, last time.Time
	denied      bool // the user said no
	noes        int  // with ask-always: in a row
	small       bool // the last question did not fit the terminal
	unanswered  int  // questions in a row
	awayUntil   time.Time
	asking      chan struct{} // closed when the open question has its answer; nil: none
	answered    func(answer)
	problem     string

	env    []string // the secret, while the tool is unlocked
	box    *running
	opened chan struct{} // closed when the box that is being made is there or failed; nil: none
	undo   func()        // leaves direct

	limit limit // when it is allowed for a time

	stop chan struct{} // closed when commands must end: another treatment, a lock, the end
	runs int
}

// running is a box and how many commands use it. One that was replaced closes after its last command.
type running struct {
	box
	base toolState
	runs int
	old  bool
	gone bool   // it was closed
	note string // for the first command
}

// toolState is what a sandbox was made like; when the session changed, a new one is made.
type toolState = string

// Keeper holds the tools of one session.
type Keeper struct {
	h       host
	mu      sync.Mutex
	setting sync.Mutex // one change of treatment at a time
	tools   map[string]*tool
	turn    chan struct{} // one question at a time
	delay   atomic.Int64  // answer_delay, a time.Duration
	asks    atomic.Bool   // agent_requests
	runs    int
	ended   bool
	over    chan struct{} // closed when the session ends

	left    map[*running]string // sandboxes that were replaced and still run a command, with the tool
	closing int                 // sandboxes that are ending
	leaves  int                 // calls of leave: what was read of the session before one can be out of date

	requests requests
	off      map[string]bool  // tools that the user turned off in this session
	rounds   map[string]int   // how often each tool was changed
	ending   map[string]*tool // tools whose time is over and which could not go back yet; they are off
	finished []agentenv.Timed // tools whose time is over, for the agent
	engines  map[string]bool  // tools that had a container engine of their own before
}

// timeOver is the round of the end of a time: it is no change by the user, and voids no yes.
const timeOver = -2

// limit is the time for which a tool is allowed, and what held before.
type limit struct {
	until time.Time // zero: no limit
	was   string    // the treatment, or off
	def   config.SecretTool
	off   bool // the user had turned it off
}

func newKeeper(h host) *Keeper {
	return &Keeper{h: h, left: map[*running]string{}, tools: map[string]*tool{}, turn: make(chan struct{}, 1), over: make(chan struct{}), off: map[string]bool{}, rounds: map[string]int{}, ending: map[string]*tool{}, engines: map[string]bool{}, requests: requests{refused: map[string]bool{}}}
}

// lock forgets the secret and ends what runs. The caller holds k.mu.
func (k *Keeper) lock(t *tool) {
	t.granted, t.env = false, nil
	close(t.stop)
	t.stop = make(chan struct{})
	if t.box != nil {
		k.close(t.box)
		t.box = nil
	}
}

// close ends a sandbox in the background. The caller holds k.mu.
func (k *Keeper) close(b *running) {
	if b.gone {
		return
	}
	b.gone = true
	k.closing++
	go func() {
		b.close()
		k.mu.Lock()
		k.closing--
		k.mu.Unlock()
	}()
}

// leave ends the sandboxes that no command uses, waits until they are gone, and names the tools that still run a command in
// one: they have the session's directories mounted as these were.
func (k *Keeper) leave() []string {
	busy := map[string]bool{}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.leaves++
	for _, name := range k.left {
		busy[name] = true
	}
	for name, t := range k.tools {
		if t.box == nil {
			continue
		} else if t.box.runs > 0 {
			busy[name] = true
			continue
		}
		k.close(t.box)
		t.box = nil
	}
	for end := time.Now().Add(15 * time.Second); k.closing > 0; {
		if time.Now().After(end) {
			busy["a tool that is ending"] = true
			break
		}
		k.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		k.mu.Lock()
	}
	return slices.Sorted(maps.Keys(busy))
}

// unlocked applies the time limits. The caller holds k.mu.
func (k *Keeper) unlocked(t *tool) bool {
	now := k.h.now()
	if d := t.def; t.granted && (d.Max > 0 && now.Sub(t.since) >= d.Max || d.Idle > 0 && t.runs == 0 && now.Sub(t.last) >= d.Idle) {
		k.lock(t)
	}
	return t.granted
}

// expire locks the tools whose yes is over, and puts those back that were allowed for a time.
func (k *Keeper) expire() {
	k.mu.Lock()
	var over []*tool
	for _, t := range k.tools {
		k.unlocked(t)
		if k.isOver(t) {
			over = append(over, t)
		}
	}
	for _, t := range k.ending {
		if k.isOver(t) {
			over = append(over, t)
		}
	}
	k.mu.Unlock()
	for _, t := range over { // without the lock: k.setting comes first
		k.endLimit(t)
	}
}

// isOver says whether the time of t is over and its end is due. The caller holds k.mu.
func (k *Keeper) isOver(t *tool) bool {
	now, name := k.h.now(), t.def.Name
	if k.ending[name] == t {
		return now.Sub(t.last) >= time.Minute // not more often: it can run a command of the user
	}
	return k.tools[name] == t && !t.limit.until.IsZero() && !now.Before(t.limit.until)
}

// endLimit gives a tool the treatment from before. When that fails the tool is off until it works.
func (k *Keeper) endLimit(t *tool) {
	k.setting.Lock()
	defer k.setting.Unlock()
	k.mu.Lock()
	l, name, due := t.limit, t.def.Name, k.isOver(t) && !k.ended // the user can have changed it meanwhile
	k.mu.Unlock()
	if !due {
		return
	}
	def := l.def
	if l.was == config.ToolOff {
		def = t.def
	}
	_, err := k.apply(def, l.was, 0, timeOver)
	if err != nil {
		fmt.Fprintf(os.Stderr, "the time of %s is over, and it could not go back to %s: %v\n", name, l.was, err)
		k.apply(t.def, config.ToolOff, 0, timeOver)
	}
	k.mu.Lock()
	k.off[name] = l.off // the user did not turn it off, also when it could not go back
	if err != nil {
		t.problem, t.last = err.Error(), k.h.now()
		k.ending[name] = t
	}
	e := agentenv.Timed{Kind: "tool", Target: name, Until: l.until}
	k.finished = append(slices.DeleteFunc(k.finished, func(x agentenv.Timed) bool { return x.Target == name }), e)
	k.mu.Unlock()
	k.h.log(entry{Tool: name, Decision: "the time is over"})
}

// timed lists the tools that are allowed for a time. The caller holds k.mu.
func (k *Keeper) timed() (out []agentenv.Timed) {
	for _, m := range []map[string]*tool{k.tools, k.ending} {
		for _, name := range slices.Sorted(maps.Keys(m)) {
			t := m[name]
			if t.limit.until.IsZero() {
				continue
			}
			x := agentenv.Timed{Kind: "tool", Target: name, Until: t.limit.until, Was: t.limit.was}
			if x.Was == config.ToolOff {
				x.Was = ""
			}
			if k.ending[name] == t {
				x.Problem = "it could not go back to " + x.Was + " and is off: " + t.problem
			}
			out = append(out, x)
		}
	}
	return out
}

// set gives a tool a treatment. It holds at once: commands that run are ended. The answer is for the user.
func (k *Keeper) set(def config.SecretTool, how string) (notes []string, err error) {
	return k.setIf(def, how, -1)
}

// errChanged says that the user changed the tool while a question about it was open.
var errChanged = errors.New("the tool changed meanwhile")

// setIf is set, unless the tool was changed since round, when that is not negative.
func (k *Keeper) setIf(def config.SecretTool, how string, round int) (notes []string, err error) {
	return k.allowFor(def, how, 0, round)
}

// allowFor is setIf for the time d; with 0 there is no limit.
func (k *Keeper) allowFor(def config.SecretTool, how string, d time.Duration, round int) (notes []string, err error) {
	k.setting.Lock()
	defer k.setting.Unlock()
	return k.apply(def, how, d, round)
}

// apply does what allowFor says. The caller holds k.setting.
func (k *Keeper) apply(def config.SecretTool, how string, d time.Duration, round int) (notes []string, err error) {
	if def.Engine != "" && how != config.ToolOff {
		if how == config.ToolDirect {
			return nil, errors.New("docker cannot be direct: its engine does not run in the agent's sandbox")
		}
		if err := k.h.try(def); err != nil { // now, and not at the first command
			return nil, err
		}
	}
	k.mu.Lock()
	l := limit{was: config.ToolOff, off: k.off[def.Name]}
	if t := k.tools[def.Name]; t != nil {
		timed := !t.limit.until.IsZero()
		if l.was, l.def = t.how, t.def; timed {
			l = t.limit
		}
		if (timed || d > 0) && t.how == how && reflect.DeepEqual(t.def, def) && (round < 0 || k.rounds[def.Name] == round) {
			defer k.mu.Unlock()
			if timed { // only the time changes; what runs goes on
				if d == 0 {
					t.limit = limit{}
				} else {
					t.limit.until = k.h.now().Add(d)
				}
				k.rounds[def.Name]++
			}
			return nil, nil
		}
	} else if t := k.ending[def.Name]; t != nil {
		l = t.limit
	}
	k.mu.Unlock()
	var env []string
	if how == config.ToolDirect { // first of all: when it fails, the tool stays as it is
		if env, err = k.h.secret(def); err != nil {
			return nil, err
		}
	}
	k.mu.Lock()
	if k.ended {
		k.mu.Unlock()
		return nil, errors.New("the session is ending")
	}
	if round >= 0 && k.rounds[def.Name] != round {
		k.mu.Unlock()
		return nil, errChanged
	}
	if round != timeOver {
		k.rounds[def.Name]++
	}
	if t := k.tools[def.Name]; t != nil {
		delete(k.tools, def.Name)
		k.lock(t)
		if t.answered != nil {
			t.answered(no)
		}
		undo := t.undo
		k.mu.Unlock()
		k.h.noStandIn(def.Name)
		if undo != nil {
			undo()
		}
		if undo != nil && how != config.ToolDirect {
			notes = append(notes, fmt.Sprintf("the agent had the secret of %s and may have kept it; only a new credential takes it back", def.Name))
		}
	} else {
		k.mu.Unlock()
	}
	k.mu.Lock()
	k.off[def.Name] = how == config.ToolOff
	delete(k.ending, def.Name)
	k.finished = slices.DeleteFunc(k.finished, func(x agentenv.Timed) bool { return x.Target == def.Name })
	k.mu.Unlock()
	if how == config.ToolOff {
		return notes, nil
	}
	t := &tool{def: def, how: how, stop: make(chan struct{})}
	if how == config.ToolDirect {
		if t.undo, err = k.h.direct(def, env); err != nil {
			return notes, fmt.Errorf("%s is not allowed now: %w", def.Name, err)
		}
	} else if err := k.h.standIn(def.Name); err != nil {
		return notes, err
	}
	k.mu.Lock()
	if d > 0 {
		l.until = k.h.now().Add(d)
		t.limit = l
	}
	k.tools[def.Name] = t
	k.mu.Unlock()
	return notes, nil
}

// approve answers the open question about a tool, or unlocks or locks it without one.
func (k *Keeper) approve(name string, ok bool) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	t := k.tools[name]
	switch {
	case t == nil:
		return fmt.Errorf("%s is not allowed in this session; `isolait allow tool %s` allows it", name, name)
	case t.how == config.ToolAlways && t.answered == nil && !(ok && t.denied):
		return fmt.Errorf("%s asks for each command, and none is waiting", name)
	case t.how != config.ToolAsk && t.how != config.ToolAlways:
		return fmt.Errorf("%s is allowed without a question (%s)", name, t.how)
	}
	a := no
	if ok {
		a = yes
	}
	if t.answered != nil {
		t.answered(a)
	} else {
		k.answer(t, a)
	}
	return nil
}

// answer applies what the user said. The caller holds k.mu.
func (k *Keeper) answer(t *tool, a answer) {
	now := k.h.now()
	t.small = a == unshown
	if t.how == config.ToolAlways && a == no { // it is about one command, until there are too many
		if t.noes++; t.noes < maxNoes {
			t.unanswered = 0
			return
		}
	}
	switch a {
	case unshown:
	case yes:
		t.noes = 0
		if !t.granted {
			t.since = now
		}
		t.granted, t.denied, t.unanswered, t.awayUntil, t.last = true, false, 0, time.Time{}, now
	case no:
		if t.granted {
			k.lock(t)
		}
		t.denied, t.unanswered = true, 0
	default:
		if t.unanswered++; t.unanswered >= maxAway {
			t.awayUntil = now.Add(awayPause)
		}
	}
}

// permit waits until the tool may run, or says why not. Commands that wait for the same tool share one question.
func (k *Keeper) permit(name, command string, gone <-chan struct{}) (t *tool, stop <-chan struct{}, no *toolwire.Result) {
	refuse := func(code int, format string, a ...any) (*tool, <-chan struct{}, *toolwire.Result) {
		r := toolwire.Refused(code, format, a...)
		return nil, nil, &r
	}
	k.mu.Lock()
	always := k.tools[name] != nil && k.tools[name].how == config.ToolAlways
	k.mu.Unlock()
	if always {
		return k.permitOne(name, command, gone, refuse)
	}
	var asked *tool // the question that this command waited for was about it
	for {
		k.mu.Lock()
		t := k.tools[name]
		if t == nil || k.ended {
			k.mu.Unlock()
			return refuse(statusRefused, "%s is not allowed in this sandbox; the user can allow it with: isolait allow tool %s", name, name)
		}
		if t.how == config.ToolNoAsk && !k.unlocked(t) {
			k.answer(t, yes)
		}
		switch {
		case k.unlocked(t):
			t.runs++
			k.runs++
			stop := t.stop // with the permission: a lock from here on ends this command
			k.mu.Unlock()
			return t, stop, nil
		case t.denied:
			k.mu.Unlock()
			return refuse(statusRefused, "the user refused %s. Do not try again; go on without it, or ask the user to run: isolait approve %s", name, name)
		case k.h.now().Before(t.awayUntil):
			left := t.awayUntil.Sub(k.h.now())
			k.mu.Unlock()
			return refuse(statusAway, "%s needs the user's yes, and the user did not answer. "+notBefore(left)+goOn+" The user can run: isolait approve %s", name, name)
		case asked == t && t.small:
			k.mu.Unlock()
			return refuse(statusAway, "%s needs the user's yes, and their terminal is too small for the question. "+again+" The user can run: isolait approve %s", name, name)
		case asked == t:
			k.mu.Unlock()
			return refuse(statusAway, "%s needs the user's yes, and the user did not answer. "+again+" The user can run: isolait approve %s", name, name)
		}
		if t.asking == nil {
			k.question(t, command)
		}
		wait := t.asking
		asked = t
		k.mu.Unlock()
		select {
		case <-wait:
		case <-gone:
			return refuse(statusAway, "")
		}
	}
}

// permitOne is permit for a tool that asks for each command.
func (k *Keeper) permitOne(name, command string, gone <-chan struct{}, refuse func(int, string, ...any) (*tool, <-chan struct{}, *toolwire.Result)) (*tool, <-chan struct{}, *toolwire.Result) {
	select {
	case k.turn <- struct{}{}:
	case <-gone:
		return refuse(statusAway, "")
	case <-k.over:
		return refuse(statusAway, "the session is ending")
	}
	defer func() { <-k.turn }()
	k.mu.Lock()
	t := k.tools[name]
	switch {
	case t == nil || k.ended || t.how != config.ToolAlways:
		k.mu.Unlock()
		return refuse(statusAway, "%s changed while the command waited; try again", name)
	case t.denied:
		k.mu.Unlock()
		return refuse(statusRefused, "the user refused %s %d times. Do not try again; go on without it, or ask the user to run: isolait approve %s", name, maxNoes, name)
	case k.h.now().Before(t.awayUntil):
		left := t.awayUntil.Sub(k.h.now())
		k.mu.Unlock()
		return refuse(statusAway, "%s needs the user's yes, and the user did not answer. "+notBefore(left)+goOn, name)
	}
	got, stop := make(chan answer, 1), t.stop
	t.asking = make(chan struct{})
	t.answered = func(a answer) {
		select {
		case got <- a:
		default:
		}
	}
	k.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), t.def.Answer)
	defer cancel()
	shown := make(chan answer, 1)
	go func() {
		if len(command) > maxShown {
			shown <- unshown
			return
		}
		shown <- k.shown(ctx, attach.Question{Title: "isolait approve " + name, Lines: []string{command}, Ends: []string{"the agent can use " + name + " for this command only"}})
	}()
	a := unanswered
	select {
	case a = <-got:
	case a = <-shown:
	case <-gone:
	case <-stop:
	case <-ctx.Done():
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	close(t.asking)
	t.asking, t.answered = nil, nil
	select {
	case <-stop: // changed or turned off meanwhile
		return refuse(statusRefused, "the user ended the access to %s", name)
	default:
	}
	k.answer(t, a)
	switch a {
	case yes: // of the whole command: the terminal shows all of it or says that it cannot
		t.granted = false
		t.runs++
		k.runs++
		return t, stop, nil
	case no:
		return refuse(statusRefused, "the user refused this command. Do not run it again; go on without it")
	case unshown:
		return refuse(statusAway, "%s needs the user's yes, and their terminal is too small for the question. "+again, name)
	}
	return refuse(statusAway, "%s needs the user's yes, and the user did not answer. "+again, name)
}

// question puts one question to the user in the background. The caller holds k.mu.
func (k *Keeper) question(t *tool, command string) {
	done, got := make(chan struct{}), make(chan answer, 1)
	t.asking = done
	t.answered = func(a answer) {
		select {
		case got <- a:
		default:
		}
	}
	go func() {
		a := unanswered
		select {
		case k.turn <- struct{}{}:
			ctx, cancel := context.WithTimeout(context.Background(), t.def.Answer)
			shown := make(chan answer, 1)
			go func() {
				shown <- k.shown(ctx, attach.Question{Title: "isolait approve " + t.def.Name, Lines: []string{clean(command, 200)}, Ends: useLines(t.def, t.how, t.def.Name)})
			}()
			select {
			case a = <-got:
			case a = <-shown:
			case <-ctx.Done():
				select {
				case a = <-got:
				default:
				}
			}
			cancel()
			<-k.turn
		case a = <-got: // answered with `isolait approve` before its turn
		}
		k.mu.Lock()
		k.answer(t, a)
		t.asking, t.answered = nil, nil
		k.mu.Unlock()
		close(done)
	}()
}

// boxFor returns the tool's sandbox, made now if there is none or the session's directories changed.
func (k *Keeper) boxFor(t *tool, stop <-chan struct{}) (*running, error) {
	for {
		k.mu.Lock()
		leaves := k.leaves
		k.mu.Unlock()
		base, err := k.h.workspaces() // each time: they can change while a sandbox is made
		if err != nil {
			return nil, err
		}
		like := fmt.Sprintf("%v %v", base.Workspaces, base.Spec.GuardOpen)
		k.mu.Lock()
		select {
		case <-stop:
			k.mu.Unlock()
			return nil, errors.New("locked")
		default:
		}
		if leaves != k.leaves {
			k.mu.Unlock()
			continue
		}
		if b := t.box; b != nil && b.base == like {
			b.runs++ // so that nothing closes it
			k.mu.Unlock()
			if b.alive() {
				return b, nil
			}
			k.mu.Lock()
			b.runs--
			k.forget(t, b)
			k.mu.Unlock()
			continue
		}
		if wait := t.opened; wait != nil {
			k.mu.Unlock()
			<-wait
			continue
		}
		done := make(chan struct{})
		t.opened = done
		env := t.env
		k.mu.Unlock()

		var b box
		if env == nil {
			env, err = k.h.secret(t.def)
		}
		if err == nil {
			b, err = k.h.open(t.def, env, base)
		}
		k.mu.Lock()
		t.opened = nil
		close(done)
		t.problem = ""
		if err != nil {
			t.problem = err.Error()
			k.mu.Unlock()
			return nil, err
		}
		select {
		case <-stop: // locked in the meantime
			k.mu.Unlock()
			b.close()
			return nil, errors.New("locked")
		default:
		}
		if t.box != nil {
			k.forget(t, t.box)
		}
		t.env, t.box = env, &running{box: b, base: like}
		if t.def.Engine == config.DockerPerSession {
			if k.engines[t.def.Name] {
				t.box.note = "this is a new container engine: the images, containers and volumes from before are gone"
			}
			k.engines[t.def.Name] = true
		}
		k.mu.Unlock()
	}
}

// forget has the next command make a new sandbox. The one that was used closes after its last command. The caller holds k.mu.
func (k *Keeper) forget(t *tool, b *running) {
	if t.box == b {
		t.box = nil
	}
	if b.old = true; b.runs == 0 {
		k.close(b)
	} else if !b.gone {
		k.left[b] = t.def.Name
	}
}

// serve is one command of the agent.
func (k *Keeper) serve(c *net.UnixConn, r toolwire.Request, files []*os.File) toolwire.Result {
	sig := toolwire.Signals(c)
	gone, pass := make(chan struct{}), make(chan os.Signal, 8)
	go func() { // before the tool runs, a signal means that nobody waits any more
		defer close(gone)
		for s := range sig {
			select {
			case pass <- s:
			default:
			}
		}
	}()
	if r.Ask != nil {
		return k.request(*r.Ask, gone)
	}
	return k.command(r, files, pass, gone)
}

func (k *Keeper) command(r toolwire.Request, files []*os.File, sig <-chan os.Signal, gone <-chan struct{}) toolwire.Result {
	e := entry{Tool: r.Tool, Args: r.Args}
	k.mu.Lock()
	t := k.tools[r.Tool]
	busy := k.runs >= maxRuns
	k.mu.Unlock()
	if t == nil || t.how == config.ToolDirect {
		return toolwire.Refused(statusRefused, "%s is not allowed in this sandbox", clean(r.Tool, 40))
	}
	if busy {
		return toolwire.Refused(statusAway, "too many commands run at once; try again when one has ended")
	}
	finish := func(decision string, res toolwire.Result) toolwire.Result {
		k.mu.Lock()
		e.secrets = t.env
		k.mu.Unlock()
		e.Decision, e.Exit = decision, res.Code
		k.h.log(e)
		return res
	}
	if w := refused(t.def.Refuse, r.Args, t.def.Deep); w != "" {
		return finish("refused", toolwire.Refused(statusRefused, "%s %s is refused in the sandbox, because it can show or change the credential. This is not an error to work around", r.Tool, w))
	}
	t, stop, no := k.permit(r.Tool, whole(r.Tool, r.Args), gone)
	if no != nil {
		t = k.toolNamed(r.Tool)
		return finish("no permission", *no)
	}
	defer func() {
		k.mu.Lock()
		t.runs--
		k.runs--
		t.last = k.h.now()
		k.mu.Unlock()
	}()
	b, err := k.boxFor(t, stop)
	if err != nil {
		select {
		case <-stop:
			return finish("ended", toolwire.Refused(statusRefused, "the user ended the access to %s", r.Tool))
		default:
		}
		return finish("failed", toolwire.Refused(1, "%s could not be started; the user sees why in `isolait status`", r.Tool))
	}
	k.mu.Lock()
	note := b.note
	b.note = ""
	k.mu.Unlock()
	end := make(chan struct{})
	over := make(chan struct{})
	go func() {
		select {
		case <-stop:
			close(end)
		case <-gone:
			close(end)
		case <-over:
		}
	}()
	began := k.h.now()
	res, err := b.run(r, files, sig, end)
	close(over)
	if err == nil && (res.Code != 0 || res.Signal != 0) {
		res.Text += k.missedHosts(t.def, b.refusedHosts(began))
	}
	if note != "" {
		res.Text = strings.TrimSuffix(note+". "+res.Text, ". ")
	}
	k.mu.Lock()
	if b.runs--; b.old && b.runs == 0 {
		delete(k.left, b)
		k.close(b)
	}
	k.mu.Unlock()
	if err != nil {
		return finish("ended", toolwire.Refused(statusRefused, "the access to %s ended while it ran", r.Tool))
	}
	return finish("run", res)
}

// toolNamed never returns nil: a tool that is gone has no secret to hide.
func (k *Keeper) toolNamed(name string) *tool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if t := k.tools[name]; t != nil {
		return t
	}
	return &tool{}
}

// status lists the allowed tools, and says whether the agent may ask for changes.
func (k *Keeper) status() daemon.KeeperStatus {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []daemon.ToolStatus
	for _, name := range slices.Sorted(maps.Keys(k.tools)) {
		t := k.tools[name]
		s := daemon.ToolStatus{Name: name, How: t.how, Last: t.problem}
		if t.def.Engine == config.DockerOff {
			s.Note = config.RootWarning
		}
		switch {
		case t.denied && t.how == config.ToolAlways:
			s.State = "refused by the user"
		case t.how == config.ToolAlways && t.asking == nil:
			s.State = "asks for each command"
		case t.how != config.ToolAsk && t.how != config.ToolAlways || k.unlocked(t):
			s.State = "unlocked"
		case t.asking != nil:
			s.State = "waiting for the user"
		case t.denied:
			s.State = "refused by the user"
		default:
			s.State = "locked"
		}
		out = append(out, s)
	}
	asks := daemon.RequestsOn
	switch {
	case !k.asks.Load():
		asks = ""
	case k.requests.noes >= maxNoes:
		asks = fmt.Sprintf("off: you refused %d", k.requests.noes)
	}
	known, off := k.h.known()
	for n, is := range k.off {
		if is && !slices.Contains(off, n) {
			off = append(off, n)
		}
	}
	return daemon.KeeperStatus{Tools: out, Requests: asks, Known: known, Off: off, Timed: k.timed(), Ended: slices.Clone(k.finished)}
}

// end locks everything for good.
func (k *Keeper) end() {
	k.setting.Lock()
	defer k.setting.Unlock()
	k.mu.Lock()
	if !k.ended {
		close(k.over)
	}
	k.ended = true
	tools := k.tools
	k.tools = map[string]*tool{}
	var boxes []*running
	for _, t := range tools {
		if t.box != nil {
			boxes = append(boxes, t.box)
			t.box = nil // closed below, and waited for
		}
		k.lock(t)
		if t.answered != nil {
			t.answered(no)
		}
	}
	k.mu.Unlock()
	var wg sync.WaitGroup
	for _, b := range boxes {
		wg.Go(b.close)
	}
	for name, t := range tools {
		k.h.noStandIn(name)
		if t.undo != nil {
			t.undo()
		}
	}
	wg.Wait()
}

// whole is a command with nothing left out: what cannot be seen is written as an escape.
func whole(tool string, args []string) string {
	s := tool
	for _, a := range args {
		if strings.ContainsFunc(a, func(r rune) bool { return !unicode.IsPrint(r) }) || !utf8.ValidString(a) {
			s += " $" + strconv.QuoteToASCII(a)
		} else {
			s += " " + agentenv.Quote(a)
		}
	}
	return s
}

const maxShown = 8000 // more fits no terminal

// clean makes text of the agent safe to show: no control characters, one line, not endless.
func clean(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return '?'
		}
		return r
	}, s)
	if rs := []rune(s); len(rs) > limit {
		return string(rs[:limit]) + " …"
	}
	return s
}
