package keeper

import (
	"context"
	"fmt"
	"os"
	"path"
	"slices"
	"time"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/toolwire"
)

// The agent may ask the user for one port, one host name or one held folder. It only names it: the question is written
// here, and a yes runs the code of the typed command.

const maxNoes = 3 // after so many refusals the agent may not ask in this session any more

var requestWait = time.Minute // how long a question waits for the user; shorter in tests

// change is what a request would do.
type change struct {
	name        string // such as "port 3000": what the user refused is not asked again
	title, text string // for the user
	fix         string // the command that the user can type
	do          func() toolwire.Result
}

// requests is what the user said to the agent's requests so far.
type requests struct {
	on      bool
	refused map[string]bool
	noes    int
	away    time.Time // until then nobody is asked
}

const (
	goOn   = "Go on with other work and say what is left."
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
		r = toolwire.Refused(statusAway, "refused: the user is away and was asked a short time ago. "+goOn+typeIt, c.fix)
	default:
		return nil
	}
	return &r
}

// request is one request of the agent. gone closes when its command has ended.
func (k *Keeper) request(a toolwire.Ask, gone <-chan struct{}) toolwire.Result {
	finish := func(decision string, r toolwire.Result) toolwire.Result {
		k.h.log(entry{Tool: "request", Args: []string{a.Kind, a.Target}, Decision: decision, Exit: r.Code})
		return r
	}
	if !k.requests.on {
		return toolwire.Refused(1, "requests are off in this session; `isolait whoami check` has the command for the user")
	}
	c, r := k.h.look(a.Kind, a.Target)
	if c == nil {
		return finish("not asked", r)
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
	ans := k.shown(ctx, c.title, c.text)
	select {
	case <-gone: // nobody waits for it any more, so a yes in this moment grants nothing
		ans = unanswered
	default:
	}
	cancel()
	<-k.turn

	k.mu.Lock()
	switch q := &k.requests; {
	case k.ended:
		ans = unanswered
	case ans == no:
		q.refused[c.name] = true
		q.noes++
	case ans == unanswered: // also when the command was ended: starting it again must not ring the bell again
		q.away = k.h.now().Add(awayPause)
	}
	k.mu.Unlock()
	switch ans {
	case yes:
		r := c.do()
		if r.Code == statusAway {
			return finish("folder changed", r)
		}
		if r.Code != 0 {
			return finish("failed", r)
		}
		k.h.changed()
		return finish("granted", r)
	case no:
		return finish("refused by the user", toolwire.Refused(statusRefused, "the user refused %s. Do not ask again; go on without it.", c.name))
	}
	return finish("no answer", toolwire.Refused(statusAway, "refused: the user did not answer and seems to be away. "+goOn+typeIt, c.fix))
}

// look says what a request would do, or answers it without the user.
func (m *machine) look(kind, target string) (*change, toolwire.Result) {
	bad := func(format string, a ...any) (*change, toolwire.Result) {
		return nil, toolwire.Refused(1, format, a...)
	}
	check := kind
	switch kind {
	case "port", "host":
	case "write":
		check = "path"
		if !path.IsAbs(target) {
			return bad("write needs a path from the root, such as /workspaces/app/dist")
		}
	default:
		return bad("only a port, a host or write can be requested")
	}
	if target != clean(target, 1000) {
		return bad("that is not a name that can be shown to the user")
	}
	p, err := daemon.AgentPolicy(m.base, m.id)
	if err != nil {
		return bad("the session did not answer; try again")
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
	const ends = "It holds until the session ends."
	c := &change{fix: a.Fix}
	switch kind {
	case "port":
		c.name = "port " + a.Target
		c.title = "The agent asks for port " + a.Target + " of your machine"
		c.text = "It can then use whatever answers at 127.0.0.1:" + a.Target + ", as you can.\n" + ends
		c.do = func() toolwire.Result {
			if _, err := daemon.AllowPorts(m.base, m.id, a.Target); err != nil {
				return m.failed(c, err)
			}
			return toolwire.Result{Text: "granted: port " + a.Target + " is open; connect to 127.0.0.1"}
		}
	case "host":
		name := a.Fix[len("allow egress host:"):]
		c.name = "host " + name
		c.title = "The agent asks for the host " + name
		c.text = "It can then send data there and get data from it. Check the spelling of the name.\n" + ends
		c.do = func() toolwire.Result {
			if _, err := daemon.EgressChange(m.base, m.id, "allow", "host:"+name); err != nil {
				return m.failed(c, err)
			}
			return toolwire.Result{Text: "granted: " + name + " is open now"}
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
		c.title = "The agent asks to write to " + a.Target + " on your disk"
		c.text = fmt.Sprintf("Now: %d files added, %d replaced, %d deleted. Later writes reach your disk directly.\nYour own tools may run what is in it. %s", ask.Added, ask.Replaced, ask.Deleted, ends)
		c.do = func() toolwire.Result {
			w, err := daemon.SetWrite(m.base, m.id, true, a.Target, ask.ID, false)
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

// failed is for a yes that could not be carried out. The reason can name things of the host, so it is for the user only.
func (m *machine) failed(c *change, err error) toolwire.Result {
	fmt.Fprintf(os.Stderr, "%s was approved and failed: %v\n", c.name, err)
	text := "the user agreed to %s, but it failed."
	if c.name[:5] == "write" {
		text += " A program in the sandbox may still use the folder: end it, then ask again."
	}
	return toolwire.Refused(1, text+typeIt, c.name, c.fix)
}
