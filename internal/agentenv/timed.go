package agentenv

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/netd"
)

// Timed is a grant that ends by itself. When it ends, what held before holds again.
type Timed struct {
	Kind   string    `json:"kind"`   // egress, host, port, write or tool
	Target string    `json:"target"` // the level, the host or range, the port, the path in the sandbox, the tool
	Until  time.Time `json:"until"`
	Was    string    `json:"was,omitempty"` // egress: the level that holds then; tool: its treatment, or "" for not allowed

	Problem string `json:"problem,omitempty"` // it is over and could not be ended yet; for the user only
}

// When says when it ends, or ended.
func (t Timed) When(now time.Time) string {
	left := t.Until.Sub(now).Round(time.Second)
	if left <= 0 {
		return fmt.Sprintf("ended at %s, %s ago", t.Until.Local().Format("15:04"), Span(-left))
	}
	return fmt.Sprintf("until %s, %s from now", t.Until.Local().Format("15:04"), Span(left))
}

// Span writes a time in words, such as "15 minutes" or "1 hour 30 minutes".
func Span(d time.Duration) string {
	if d < time.Second {
		return "a moment"
	}
	if d >= 10*time.Minute {
		d = d.Round(time.Minute)
	}
	var out []string
	for _, u := range []struct {
		size time.Duration
		name string
	}{{24 * time.Hour, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}, {time.Second, "second"}} {
		n := d / u.size
		if d -= n * u.size; n == 0 {
			continue
		}
		s := fmt.Sprintf("%d %s", n, u.name)
		if n > 1 {
			s += "s"
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

// covers says whether t grants target.
func (t Timed) covers(kind, target string, denied []string) bool {
	level, allow := "", []string(nil)
	switch {
	case kind == "path" && t.Kind == "write":
		return within(target, t.Target)
	case kind != "host":
		return t.Kind == kind && t.Target == target
	case t.Kind == "egress":
		level = t.Target
	case t.Kind == "host":
		level, allow = string(netd.LevelTool), []string{t.Target}
	default:
		return false
	}
	why, _, err := netd.Judge(level, allow, denied, target)
	return err == nil && why == ""
}

// limit adds to an answer that what is granted ends, or that it has ended.
func (p Policy) limit(kind string, a Answer, now time.Time) Answer {
	if a.Granted && a.Fix == "" {
		if kind == "host" { // without the grants that end
			level, allowed := p.Egress.Level, slices.Clone(p.Egress.Allowed)
			for _, t := range p.Timed {
				if t.Kind == "egress" {
					level = t.Was
				}
				allowed = slices.DeleteFunc(allowed, func(h string) bool { return t.Kind == "host" && h == t.Target })
			}
			if why, _, err := netd.Judge(level, allowed, p.Egress.Denied, a.Target); err != nil || why == "" {
				return a
			}
		}
		var last Timed
		for _, t := range p.Timed {
			if t.covers(kind, a.Target, p.Egress.Denied) && t.Until.After(last.Until) {
				last = t
			}
		}
		if last.Kind != "" {
			a.Why += ", " + last.When(now)
		}
		return a
	}
	var last Timed
	for _, t := range p.Ended {
		if t.covers(kind, a.Target, p.Egress.Denied) && t.Until.After(last.Until) {
			last = t
		}
	}
	if last.Kind != "" {
		a.Why += "; it was open for a time, which " + last.When(now)
	}
	return a
}
