package netd

import (
	"fmt"
	"net/netip"
)

// flow is an established forwarded connection. A narrowing change closes the flows it no longer permits; stop closes
// both halves of the connection.
type flow struct {
	dst   netip.Addr
	names []string
	stop  func()
}

// track registers an established flow and checks it once more against the policy: a change that landed between the
// connect's check and this registration is applied here, and a change after it finds the flow in the table. It reports
// whether the flow may run.
func (e *Engine) track(f *flow) bool {
	e.flowMu.Lock()
	e.flows[f] = struct{}{}
	e.flowMu.Unlock()
	if err := e.cfg.Policy.stillPermits(f.dst, f.names); err != nil {
		e.cfg.Logf("closed a connection to %s: %v", f.dst, err)
		f.stop()
		return false
	}
	return true
}

func (e *Engine) untrack(f *flow) {
	e.flowMu.Lock()
	delete(e.flows, f)
	e.flowMu.Unlock()
}

// closeNotPermitted ends every established flow the policy no longer permits. A lapsed grant does not count: only a
// narrowed policy closes a connection.
func (e *Engine) closeNotPermitted() {
	e.flowMu.Lock()
	var fs []*flow
	for f := range e.flows {
		fs = append(fs, f)
	}
	e.flowMu.Unlock()
	for _, f := range fs {
		if err := e.cfg.Policy.stillPermits(f.dst, f.names); err != nil {
			e.cfg.Logf("closed a connection to %s: %v", f.dst, err)
			f.stop()
		}
	}
}

// EgressCommand applies one runtime change: "egress-set LEVEL", "egress-allow ENTRY", "egress-revoke ENTRY", "egress-deny ENTRY"
// or "egress-undeny ENTRY". The
// engine validates the argument itself, whoever sent it. A change that narrows the policy closes the flows it no
// longer permits, and the new policy applies to the next connect and the next DNS answer at once.
func (e *Engine) EgressCommand(verb, arg string) error {
	p := e.cfg.Policy
	switch verb {
	case "egress-set":
		l, err := ParseLevel(arg)
		if err != nil {
			return err
		}
		if p.setLevel(l) {
			e.closeNotPermitted()
		}
	case "egress-allow":
		r, err := ParseRule(arg)
		if err != nil {
			return err
		}
		if err := CheckAllowEntry(r, p.wildcardsOK); err != nil {
			return err
		}
		p.addAllow(r)
	case "egress-revoke": // an entry added at runtime, for a secret tool that ran in the sandbox
		r, err := ParseRule(arg)
		if err != nil {
			return err
		}
		p.removeAllow(r)
		e.closeNotPermitted()
	case "egress-deny":
		r, err := ParseRule(arg)
		if err != nil {
			return err
		}
		p.addDeny(r)
		e.closeNotPermitted()
	case "egress-undeny": // the daemon asks only for a denial made at runtime
		r, err := ParseRule(arg)
		if err != nil {
			return err
		}
		p.removeDeny(r)
	default:
		return fmt.Errorf("unknown egress command %q", verb)
	}
	return nil
}
