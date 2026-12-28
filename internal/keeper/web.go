package keeper

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/toolwire"
)

const maxHosts = 64

// lookHosts is look for host names: all that `isolait allow egress host:` takes, in one question.
func (m *machine) lookHosts(p agentenv.Policy, names []string, d time.Duration) (*change, toolwire.Result) {
	base, err := m.workspaces()
	if err != nil {
		return nil, toolwire.Refused(1, "the session did not answer; try again")
	}
	open, r := hostsToOpen(p, base.Spec.Egress.WildcardsOK, names)
	if open == nil {
		return nil, r
	}
	c := &change{name: "host " + strings.Join(slices.Sorted(slices.Values(open)), " "), fix: allowHosts(open)}
	for _, n := range open {
		c.ends = append(c.ends, "the agent can reach "+n)
		if on := netd.AnyoneCanPublish(strings.TrimPrefix(n, "*.")); on != "" {
			c.ends = append(c.ends, "anyone can publish on "+on)
		}
	}
	c.saved = m.hooks.Saved("host", open...)
	c.do = func() toolwire.Result {
		now, late := m.networkSince(p.Egress)
		if late != nil {
			return *late
		}
		if err := openAll(func(verb, name string) error {
			var limit time.Duration
			if verb == "allow" {
				limit = d
			}
			_, err := daemon.EgressFor(m.base, m.id, verb, "host:"+name, limit)
			return err
		}, now.Allowed, open); err != nil {
			return m.failed(c, err)
		}
		return toolwire.Result{Text: "granted: " + strings.Join(open, ", ") + " can be reached now"}
	}
	return c, toolwire.Result{}
}

func allowHosts(names []string) string {
	fix := "allow egress"
	for _, n := range names {
		fix += " " + agentenv.Quote("host:"+n)
	}
	return fix
}

// networkSince is the network policy now, or the answer to the agent when the user narrowed or changed it since then, while
// the question was open: that is stronger than the yes.
func (m *machine) networkSince(then agentenv.Egress) (agentenv.Egress, *toolwire.Result) {
	p, err := daemon.AgentPolicy(m.base, m.id)
	if err != nil {
		r := toolwire.Refused(1, "the user agreed, but the session did not answer; nothing was changed")
		return p.Egress, &r
	}
	if changedSince(then, p.Egress) {
		r := toolwire.Refused(statusAway, "the user agreed, but changed the network after they were asked, so nothing was done. Look with isolait whoami, and ask again if you still need it")
		return p.Egress, &r
	}
	return p.Egress, nil
}

func changedSince(then, now agentenv.Egress) bool {
	return then.Edits != now.Edits // not the level: the end of a time is no change by the user
}

// hostsToOpen are the names that are not open yet, or nil and the answer when there is nothing to ask.
func hostsToOpen(p agentenv.Policy, wildOK, names []string) ([]string, toolwire.Result) {
	if len(names) > maxHosts {
		return nil, toolwire.Refused(1, "at most %d hosts at once; for more, ask for egress internet", maxHosts)
	}
	var open []string
	why := "the network policy allows it"
	for _, n := range names {
		if n != clean(n, 1000) {
			return nil, toolwire.Refused(1, "that is not a name that can be shown to the user")
		}
		if rule, err := netd.ParseRule(strings.ToLower(n)); err == nil && rule.Wild {
			switch {
			case netd.CheckAllowEntry(rule, wildOK) != nil:
				return nil, toolwire.Refused(1, "%s cannot be requested: %v", n, netd.CheckAllowEntry(rule, wildOK))
			case slices.Contains(p.Egress.Denied, rule.Text):
				return nil, toolwire.Refused(1, "%s cannot be requested: the user denied it", n)
			case !slices.Contains(p.Egress.Allowed, rule.Text) && !slices.Contains(open, rule.Text) && !everyHost(p.Egress.Level):
				open = append(open, rule.Text)
			}
			continue
		}
		a, err := p.Check("host", n, false)
		name, isName := strings.CutPrefix(a.Fix, "allow egress host:")
		switch {
		case err != nil:
			return nil, toolwire.Refused(1, "%v", err)
		case a.Granted:
			if strings.Contains(a.Why, "until") {
				why = a.Why
			}
		case a.Fix == "":
			return nil, toolwire.Refused(1, "%s cannot be requested: %s. No command would grant it", a.Target, a.Why)
		case !isName:
			return nil, toolwire.Refused(1, "%s cannot be requested: %s. Tell the user what you need and why; they can type: isolait %s", a.Target, a.Why, a.Fix)
		case !slices.Contains(open, name):
			open = append(open, name)
		}
	}
	if len(open) == 0 {
		return nil, toolwire.Result{Text: "granted already: " + why}
	}
	return open, toolwire.Result{}
}

func everyHost(level string) bool {
	l, err := netd.ParseLevel(level)
	return err == nil && l.Rank() >= netd.LevelInternet.Rank()
}

// openAll opens every host or none: it lends them, which can be taken back without a trace, before it allows them. What is
// in already was opened by somebody else, such as a tool, and is not taken back.
func openAll(change func(verb, name string) error, already, names []string) error {
	mine := slices.DeleteFunc(slices.Clone(names), func(n string) bool { return slices.Contains(already, n) })
	for i, n := range mine {
		if err := change("lend", n); err != nil {
			for _, back := range mine[:i] {
				if err := change("revoke", back); err != nil {
					fmt.Fprintf(os.Stderr, "%s stays open: %v\n", back, err)
				}
			}
			return err
		}
	}
	for _, n := range names {
		if err := change("allow", n); err != nil { // it is open all the same, and closes with the session
			fmt.Fprintf(os.Stderr, "%s is open, and not noted as allowed: %v\n", n, err)
			mine = slices.DeleteFunc(slices.Clone(mine), func(m string) bool { return m == n })
		}
	}
	for _, n := range mine { // allowed for a time, a host would else stay lent after it
		if err := change("revoke", n); err != nil {
			fmt.Fprintf(os.Stderr, "%s stays open until the session ends: %v\n", n, err)
		}
	}
	return nil
}

// lookLevel is look for a wider network.
func (m *machine) lookLevel(p agentenv.Policy, want string, d time.Duration) (*change, toolwire.Result) {
	egress := p.Egress
	c, r := levelChange(egress.Level, want)
	if c == nil {
		for _, t := range p.Timed {
			if t.Kind == "egress" && r.Code == 0 {
				r.Text += ", " + t.When(m.now())
			}
		}
		return nil, r
	}
	c.saved = m.hooks.Saved("egress", want)
	c.do = func() toolwire.Result {
		if _, late := m.networkSince(egress); late != nil {
			return *late
		}
		if _, err := daemon.EgressFor(m.base, m.id, "allow", want, d); err != nil {
			return m.failed(c, err)
		}
		return toolwire.Result{Text: "granted: the network level is " + want + " now"}
	}
	return c, toolwire.Result{}
}

func levelChange(now, want string) (*change, toolwire.Result) {
	c := &change{name: "egress " + want, fix: "allow egress " + want}
	switch want {
	case string(netd.LevelSafe):
		c.ends = []string{"the agent can reach package registries, GitHub, documentation and search"}
	case string(netd.LevelInternet):
		c.ends = []string{"the agent can reach every public address, and send to it what it can read here"}
	case string(netd.LevelLan):
		if now == want {
			break
		}
		return nil, toolwire.Refused(1, "lan cannot be requested. Tell the user what you need and why; they can type: isolait allow egress lan")
	default:
		return nil, toolwire.Refused(1, "only egress safe or egress internet can be requested; for one host: isolait request host NAME")
	}
	l, _ := netd.ParseLevel(want)
	if have, err := netd.ParseLevel(now); err != nil {
		return nil, toolwire.Refused(1, "the network of this session has no level that can be raised")
	} else if have.Rank() >= l.Rank() {
		return nil, toolwire.Result{Text: "granted already: the network level is " + now}
	}
	return c, toolwire.Result{}
}

// Typed is the command that the user can type for a request about the network, for a session in which requests are off; or
// the answer when there is none.
func Typed(p agentenv.Policy, kind string, names []string) (fix string, r toolwire.Result) {
	if kind == "egress" {
		c, r := levelChange(p.Egress.Level, names[0])
		if c == nil {
			return "", r
		}
		return c.fix, r
	}
	var wildOK []string // the sandbox does not know which patterns the config names: the typed command judges them
	for _, n := range names {
		wildOK = append(wildOK, strings.ToLower(n))
	}
	open, r := hostsToOpen(p, wildOK, names)
	if open == nil {
		return "", r
	}
	return allowHosts(open), r
}
