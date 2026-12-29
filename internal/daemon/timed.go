package daemon

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/netd"
)

const maxEnded = 32 // grants that are over, which the agent is told about

// limits are the grants of a session that end by themselves. The session's lock guards them.
type limits struct {
	on    []agentenv.Timed
	ended []agentenv.Timed
}

func (l *limits) at(kind, target string) *agentenv.Timed {
	for i, t := range l.on {
		if t.Kind == kind && (t.Target == target || kind == "egress") { // there is one level
			return &l.on[i]
		}
	}
	return nil
}

func (l *limits) set(t agentenv.Timed) {
	l.drop(t.Kind, t.Target)
	same := func(e agentenv.Timed) bool { return e.Kind == t.Kind && e.Target == t.Target }
	l.on, l.ended = append(l.on, t), slices.DeleteFunc(l.ended, same)
}

func (l *limits) drop(kind, target string) {
	l.on = slices.DeleteFunc(l.on, func(t agentenv.Timed) bool {
		return t.Kind == kind && (t.Target == target || kind == "egress")
	})
}

// dropIn forgets the limits of paths in the mount dst, which has gone or is another one now.
func (l *limits) dropIn(dst string) {
	l.on = slices.DeleteFunc(l.on, func(t agentenv.Timed) bool { return t.Kind == "write" && strings.HasPrefix(t.Target, dst+"/") })
}

// wallClock is without the clock that stands still while the machine sleeps.
func wallClock() time.Time { return time.Now().Round(0) }

// endTimed ends the grants whose time is over at now, and reports whether there was one. What fails is tried again at the
// next call. The caller holds s.mu.
func (s *sessionState) endTimed(now time.Time, send func(string) (string, error), closeWrite func(path string) error) (any bool) {
	for _, t := range slices.Clone(s.limits.on) {
		if now.Before(t.Until) {
			continue
		}
		any = true
		if err := s.endOne(t, send, closeWrite); err != nil {
			if at := s.limits.at(t.Kind, t.Target); at.Problem != err.Error() {
				at.Problem = err.Error()
				fmt.Fprintf(os.Stderr, "the time of %s %s is over, and it could not be ended: %v\n", t.Kind, t.Target, err)
			}
			continue
		}
		s.limits.drop(t.Kind, t.Target)
		t.Problem = ""
		s.limits.ended = append(s.limits.ended, t)
		s.limits.ended = s.limits.ended[max(len(s.limits.ended)-maxEnded, 0):]
	}
	return any
}

func (s *sessionState) endOne(t agentenv.Timed, send func(string) (string, error), closeWrite func(path string) error) error {
	switch t.Kind {
	case "egress":
		if _, err := send("egress-set " + t.Was); err != nil {
			return err
		}
		s.egress.Level = t.Was
	case "host":
		if slices.Contains(s.egress.Lent, t.Target) {
			return nil // a tool needs it, and gives it back
		}
		if _, err := send("egress-revoke " + t.Target); err != nil {
			return err
		}
		s.egress.Allow = without(s.egress.Allow, t.Target)
	case "port":
		if _, err := send("deny " + t.Target); err != nil && !strings.HasSuffix(err.Error(), "is not open") {
			return err
		}
	case "write":
		return closeWrite(t.Target)
	}
	if t.Kind != "port" {
		s.egress.note(time.Now(), "ended", t.Kind+" "+t.Target)
	}
	return nil
}

func without(list []string, v string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(x string) bool { return x == v })
}

// note keeps a change for the status.
func (e *EgressStatus) note(at time.Time, verb, what string) {
	e.Changes = append(slices.Clone(e.Changes), at.Local().Format("15:04:05")+" "+verb+" "+what)
	e.Changes = e.Changes[max(len(e.Changes)-maxChanges, 0):]
}

// egressFor is changeEgress for a grant that ends after d, or, with 0, for one without a limit.
func (s *sessionState) egressFor(send func(string) (string, error), id, verb, arg string, d time.Duration) (EgressStatus, error) {
	kind, target := "egress", arg
	if i := strings.IndexByte(arg, ':'); i >= 0 {
		kind, target = "host", arg[i+1:]
	}
	t, level := s.limits.at(kind, target), s.egress.Level
	if t != nil {
		c := *t
		t = &c // the list changes
	}
	if verb == "deny" && t != nil {
		switch kind {
		case "egress":
			return s.denyTimed(send, id, arg, *t)
		case "host":
			if err := s.endOne(*t, send, nil); err != nil {
				return s.egress, err
			}
			s.limits.drop(kind, target)
		}
	}
	if verb == "allow" && d > 0 {
		cur, _ := netd.ParseLevel(level)
		if want, err := netd.ParseLevel(arg); err == nil && want.Rank() < cur.Rank() {
			return s.egress, fmt.Errorf("the level is %s, wider than %s, and --for only opens something for a time; without it the level becomes %s", cur, want, want)
		} else if kind == "host" && slices.Contains(ruleTexts(s.egress.Deny), ruleText(target)) {
			return s.egress, fmt.Errorf("%s is denied, and --for would not bring the denial back at its end; allow it without --for", target)
		}
	}
	if verb == "allow" && kind == "host" && d > 0 && slices.Contains(s.egress.Lent, target) { // it stays lent to the tool
		s.limits.set(agentenv.Timed{Kind: kind, Target: target, Until: wallClock().Add(d)})
		return s.egress, nil
	}
	if verb == "allow" && kind == "host" && d > 0 && t == nil && s.openAnyway(target) {
		return s.egress, nil
	}
	st, err := s.changeEgress(send, id, verb, arg)
	if err != nil || verb != "allow" {
		return st, err
	}
	switch {
	case d == 0:
		s.limits.drop(kind, target)
	case kind == "egress" && t == nil && st.Level == level: // open without a limit
	default:
		n := agentenv.Timed{Kind: kind, Target: target, Until: wallClock().Add(d)}
		if kind == "egress" {
			if n.Was = level; t != nil {
				n.Was = t.Was
			}
		}
		s.limits.set(n)
	}
	return s.egress, nil
}

// openAnyway says whether a host or range is open by something that does not end: an entry, a provider or the level.
func (s *sessionState) openAnyway(target string) bool {
	level, allow := s.egress.Level, slices.Clone(s.egress.Names)
	for _, a := range s.egress.Allow {
		if s.limits.at("host", a) == nil && !slices.Contains(s.egress.Lent, a) {
			allow = append(allow, a)
		}
	}
	if t := s.limits.at("egress", ""); t != nil {
		level = t.Was
	}
	if slices.Contains(allow, target) { // a range or a pattern, which Judge does not take
		return true
	}
	why, _, err := netd.Judge(level, allow, s.egress.Deny, target)
	return err == nil && why == ""
}

// denyTimed lowers a level that has a limit: to the one below the denied, but not above the one from before.
func (s *sessionState) denyTimed(send func(string) (string, error), id, arg string, t agentenv.Timed) (EgressStatus, error) {
	want, err := netd.ParseLevel(arg)
	if err != nil {
		return s.changeEgress(send, id, "deny", arg)
	}
	cur, _ := netd.ParseLevel(s.egress.Level)
	was, _ := netd.ParseLevel(t.Was)
	to, ok := want.Below()
	if !ok || cur.Rank() < want.Rank() {
		return s.changeEgress(send, id, "deny", arg)
	}
	if was.Rank() < to.Rank() {
		to = was
	}
	if _, err := send("egress-set " + string(to)); err != nil {
		return s.egress, err
	}
	s.limits.drop("egress", "")
	s.egress.Level = string(to)
	s.egress.Edits++
	s.egress.note(time.Now(), "deny egress", arg)
	return s.egress, nil
}

// portsFor is portOp with a limit, or, with 0, without one.
func (s *sessionState) portsFor(e commander, allow bool, spec string, d time.Duration) (PortResult, error) {
	r, err := portOp(e, allow, spec)
	if !allow {
		for _, p := range r.Changed {
			s.limits.drop("port", strconv.Itoa(p))
		}
		return r, err
	}
	if err != nil {
		return r, err
	}
	ports, err := netd.ParsePorts(spec)
	for _, p := range ports {
		at := strconv.Itoa(int(p))
		switch {
		case d == 0:
			s.limits.drop("port", at)
		case slices.Contains(r.Changed, int(p)) || s.limits.at("port", at) != nil:
			s.limits.set(agentenv.Timed{Kind: "port", Target: at, Until: wallClock().Add(d)})
		}
	}
	return r, err
}

// openWriteFor is OpenWrite with a limit, or, with 0, without one.
func (s *sessionState) openWriteFor(hm *hotMounts, p, agreed string, force bool, d time.Duration) (WriteChange, error) {
	if dst, held, ok := hm.isOpen(p); ok {
		switch t := s.limits.at("write", dst); {
		case t != nil && d == 0:
			s.limits.drop("write", dst)
			return WriteChange{Path: dst, Held: held, Already: true}, nil
		case t != nil:
			s.limits.set(agentenv.Timed{Kind: "write", Target: dst, Until: wallClock().Add(d)})
			return WriteChange{Path: dst, Held: held}, nil
		case d > 0: // open without a limit, and stays so
			return WriteChange{Path: dst, Held: held, Already: true}, nil
		}
	}
	c, err := hm.OpenWrite(p, agreed, force)
	if err == nil && c.Ask == nil && !c.Already && d > 0 {
		s.limits.set(agentenv.Timed{Kind: "write", Target: c.Path, Until: wallClock().Add(d)})
	}
	return c, err
}

// isOpen says whether a path that was guarded or held is open now, and whether it was held.
func (h *hotMounts) isOpen(p string) (dst string, held, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ws, rel, err := h.find(p)
	if err != nil {
		return "", false, false
	}
	dst = ws.Dst + "/" + rel
	return dst, h.folder[dst] != "", h.opened[dst]
}

// keepTime ends grants whose time is over, once a second. stop ends it and waits.
func (s *sessionState) keepTime(send func(string) (string, error), hm *hotMounts, changed func()) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-quit:
				return
			case <-tick.C:
			}
			s.mu.Lock()
			// by force: a program that works in a folder must not keep it open
			any := s.endTimed(wallClock(), send, func(p string) error { _, err := hm.CloseWrite(p, true); return err })
			s.mu.Unlock()
			if any {
				changed()
			}
		}
	}()
	return func() { close(quit); <-done }
}
