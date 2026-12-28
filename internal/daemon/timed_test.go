package daemon

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// listEngine keeps what it is told, as the real engine does: an entry that is allowed twice is there twice, and a revoke
// removes both.
type listEngine struct {
	fakeEngine
	level string
	allow []string
	ports map[string]bool
}

func (e *listEngine) command(line string) (string, error) {
	if _, err := e.send(line); err != nil {
		return "", err
	}
	verb, arg, _ := strings.Cut(line, " ")
	switch verb {
	case "egress-set":
		e.level = arg
	case "egress-allow":
		e.allow = append(e.allow, arg)
	case "egress-revoke":
		e.allow = without(e.allow, arg)
	case "allow":
		e.ports[arg] = true
	case "deny":
		if !e.ports[arg] {
			return "", errors.New("port " + arg + " is not open")
		}
		delete(e.ports, arg)
	case "list":
		var out []string
		for p := range e.ports {
			out = append(out, p)
		}
		slices.Sort(out)
		return strings.Join(out, " "), nil
	}
	return "", nil
}

// steps runs commands such as "allow internet 15m"; "+10m" lets time pass.
func steps(t *testing.T, s *sessionState, e *listEngine, script string) {
	t.Helper()
	now := wallClock()
	for _, line := range strings.Split(script, "; ") {
		if d, ok := strings.CutPrefix(line, "+"); ok {
			by, _ := time.ParseDuration(d)
			now = now.Add(by)
			s.endTimed(now, e.command, nil)
			continue
		}
		f := append(strings.Fields(line), "0s")
		d, err := time.ParseDuration(f[2])
		if err != nil {
			t.Fatal(err)
		}
		if spec, ok := strings.CutPrefix(f[1], "port:"); ok {
			_, err = s.portsFor(e, f[0] == "allow", spec, d)
		} else {
			_, err = s.egressFor(e.command, "s", f[0], f[1], d)
		}
		if err != nil {
			t.Errorf("%s: %s: %v", script, line, err)
		}
		if d > 0 { // the end counts from the time of the test
			for i := range s.limits.on {
				if left := time.Until(s.limits.on[i].Until); left > d-time.Second && left <= d {
					s.limits.on[i].Until = now.Add(d)
				}
			}
		}
	}
}

func TestTimedGrants(t *testing.T) {
	for _, c := range []struct{ from, script, want string }{
		{"tool", "allow internet 15m", "internet"},
		{"tool", "allow internet 15m; +14m", "internet"},
		{"tool", "allow internet 15m; +15m", "tool"},
		{"safe", "allow internet 15m; +15m", "safe"},
		{"tool", "allow internet 15m; +10m; allow internet 15m; +10m", "internet"},
		{"tool", "allow internet 15m; +10m; allow internet 15m; +15m", "tool"},
		{"tool", "allow internet 15m; allow internet; +15m", "internet"},
		{"internet", "allow internet 15m; +15m", "internet"},
		{"tool", "allow safe 15m; allow internet 1h; +15m", "internet"},
		{"tool", "allow safe 15m; allow internet 1h; +60m", "tool"},
		{"tool", "allow safe; allow internet 1h; +60m", "safe"},
		{"tool", "allow internet 15m; allow lan; +15m", "lan"},
		{"tool", "allow internet 15m; deny internet", "tool"},
		{"safe", "allow internet 15m; deny internet", "safe"},
		{"internet", "allow lan 15m; deny internet", "safe"},
		{"tool", "allow lan 15m; deny lan; +15m", "tool"},
		{"tool", "allow internet 15m; deny lan; +15m", "tool"},
		{"tool", "allow internet 15m; +15m; allow internet", "internet"},

		{"tool", "allow host:a.example 15m", "tool a.example"},
		{"tool", "allow host:a.example 15m; +15m", "tool"},
		{"tool", "allow host:a.example 15m; allow host:a.example; +15m", "tool a.example"},
		{"tool", "allow host:a.example; allow host:a.example 15m; +15m", "tool a.example"},
		{"tool", "allow host:a.example 15m; deny host:a.example; +15m", "tool"},
		{"tool", "allow internet 15m; allow host:a.example; +15m", "tool a.example"},
		{"tool", "allow cidr:192.0.2.0/24 15m; +15m", "tool"},
		{"tool", "allow cidr:192.0.2.0/24; allow cidr:192.0.2.0/24 15m; +15m", "tool 192.0.2.0/24"},
		// open by something else already: nothing changes
		{"internet", "allow host:a.example 15m", "internet"},
		{"tool", "allow host:*.example; allow host:a.example 15m", "tool *.example"},
		{"tool", "allow host:of-a-provider.example 15m", "tool"},
		{"tool", "allow internet 15m; allow host:a.example 1h; +15m", "tool a.example"},
		// a tool with --direct needs the host too
		{"tool", "allow host:a.example 15m; lend host:a.example; +15m", "tool a.example"},
		{"tool", "allow host:a.example 15m; lend host:a.example; +15m; revoke host:a.example", "tool"},
		{"tool", "allow host:a.example 15m; lend host:a.example; revoke host:a.example; +14m", "tool a.example"},
		{"tool", "allow host:a.example 15m; lend host:a.example; revoke host:a.example; +15m", "tool"},
		{"tool", "lend host:a.example; allow host:a.example 15m; +15m", "tool a.example"},
		{"tool", "lend host:a.example; allow host:a.example 15m; revoke host:a.example; +15m", "tool"},
		{"tool", "lend host:a.example; allow host:a.example; revoke host:a.example", "tool a.example"},

		{"tool", "allow port:3000 15m; +14m", "tool 3000"},
		{"tool", "allow port:3000-3001 15m; +15m", "tool"},
		{"tool", "allow port:3000; allow port:3000-3001 15m; +15m", "tool 3000"},
		{"tool", "allow port:3000 15m; allow port:3000; +15m", "tool 3000"},
		{"tool", "allow port:3000 15m; deny port:3000; allow port:3000; +15m", "tool 3000"},
	} {
		s, e := egressAt(c.from), &listEngine{level: c.from, ports: map[string]bool{}}
		s.egress.Names = []string{"of-a-provider.example"}
		steps(t, s, e, c.script)
		ports, _ := e.command("list")
		got := strings.Join(strings.Fields(strings.Join(append([]string{e.level}, append(e.allow, ports)...), " ")), " ")
		if got != c.want {
			t.Errorf("%s: %s: the engine has %q, want %q", c.from, c.script, got, c.want)
		}
		if s.egress.Level != e.level || strings.Join(s.egress.Allow, " ") != strings.Join(e.allow, " ") {
			t.Errorf("%s: the status says %s %v, the engine has %s %v", c.script, s.egress.Level, s.egress.Allow, e.level, e.allow)
		}
	}
}

// An end that fails is tried again, and the status says so meanwhile. An end leaves no denial and is not a change by the user.
func TestAnEndThatFails(t *testing.T) {
	s, e := egressAt("tool"), &listEngine{level: "tool", ports: map[string]bool{}}
	steps(t, s, e, "allow internet 1m; allow host:a.example 1m; allow port:80 1m")
	edits := s.egress.Edits
	e.fail = true
	steps(t, s, e, "+1m")
	if s.egress.Level != "internet" || len(s.limits.on) != 3 || s.limits.on[0].Problem == "" {
		t.Errorf("%+v %+v", s.egress, s.limits)
	}
	e.fail = false
	steps(t, s, e, "+1m")
	if s.egress.Level != "tool" || len(s.limits.on) != 0 || len(s.limits.ended) != 3 || len(s.egress.Deny) != 0 || s.egress.Edits != edits {
		t.Errorf("%+v %+v", s.egress, s.limits)
	}
	for _, l := range e.sent {
		if strings.HasPrefix(l, "egress-deny") {
			t.Errorf("sent %q", l)
		}
	}
	steps(t, s, e, "allow internet 1m")
	if len(s.limits.ended) != 2 {
		t.Errorf("open again, and still said to be over: %+v", s.limits.ended)
	}
	if steps(t, s, e, "deny internet"); s.egress.Edits != edits+2 {
		t.Errorf("%d changes by the user, want %d", s.egress.Edits, edits+2)
	}
}

func TestTimeOfAWrite(t *testing.T) {
	s, e := egressAt("tool"), &listEngine{}
	steps(t, s, e, "allow internet 1h")
	set := func(p string, d time.Duration) { // as openWriteFor does
		x := s.limits.on[0]
		x.Kind, x.Target, x.Until = "write", p, wallClock().Add(d)
		s.limits.set(x)
	}
	set("/workspaces/p/a", time.Minute)
	set("/workspaces/p/b", time.Hour)
	var closed []string
	s.endTimed(wallClock().Add(time.Minute), e.command, func(p string) error { closed = append(closed, p); return nil })
	if strings.Join(closed, " ") != "/workspaces/p/a" || len(s.limits.on) != 2 {
		t.Errorf("closed %v, left %+v", closed, s.limits.on)
	}
}
