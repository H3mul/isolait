package daemon

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/ctl"
	"github.com/H3mul/isolait/internal/plan"
	"github.com/H3mul/isolait/internal/session"
)

// agentPolicy is what the agent may know: the sandbox as the sandbox sees it, without host paths, variables or reasons.
func agentPolicy(spec Spec, pl *plan.Plan, g GuardStatus, e EgressStatus, ports []int) agentenv.Policy {
	p := agentenv.New()
	p.Session, p.Profile = spec.ID, spec.Profile
	if p.Leader = "Ctrl-\\"; spec.Leader != "" {
		k := strings.TrimPrefix(strings.ToLower(spec.Leader), "ctrl-")
		p.Leader = "Ctrl-" + strings.ToUpper(k)
	}
	below := func(paths []string, dir string) (out []string) {
		for _, f := range paths {
			if rel, ok := strings.CutPrefix(f, dir+"/"); ok {
				out = append(out, rel)
			}
		}
		return out
	}
	for _, en := range pl.Entries() {
		if en.Kind != plan.Workspace {
			continue
		}
		m := agentenv.Mount{Path: en.Dst, Mode: "rw", ReadOnly: below(g.Guarded, en.Dst), Held: below(g.Held, en.Dst)}
		if en.RO {
			m.Mode = "ro"
		}
		p.Mounts = append(p.Mounts, m)
	}
	for _, n := range ports {
		p.Ports = append(p.Ports, fmt.Sprint(n))
	}
	p.Egress.Level, p.Egress.Edits = e.Level, e.Edits
	for _, l := range [][]string{e.Names, e.Allow} {
		for _, n := range l {
			p.Egress.Allowed = appendUnique(p.Egress.Allowed, n)
		}
	}
	p.Egress.Denied = append(p.Egress.Denied, e.Deny...)
	p.Features["userns"] = spec.AllowUserns
	if spec.LimitsNote == "" {
		p.Limits = agentenv.Limits{Memory: spec.Limits.Memory, CPU: spec.Limits.CPU, Pids: spec.Limits.Pids}
	}
	return p
}

// about is the present policy and the engine's refusals.
func (s *sessionState) about() (agentenv.Policy, []agentenv.Denied) {
	ports, refused, keeper := s.ports(), agentenv.Refused(s.refusals("64")), s.keeper()
	s.mu.Lock()
	defer s.mu.Unlock()
	p := agentPolicy(s.spec, s.plan, s.guard(), s.egress, ports)
	p.Requests = keeper.Requests == RequestsOn
	p.KnownTools, p.ToolsOff = keeper.Known, keeper.Off
	for _, t := range keeper.Tools {
		p.Tools = append(p.Tools, agentenv.Tool{Name: t.Name, How: t.How, State: t.State})
	}
	for _, t := range append(slices.Clone(s.limits.on), keeper.Timed...) {
		t.Problem = "" // it can name things of the host
		p.Timed = append(p.Timed, t)
	}
	p.Ended = append(slices.Clone(s.limits.ended), keeper.Ended...)
	return p, refused
}

// keeper asks the keeper, if there is one. The caller must not hold s.mu: the keeper may be waiting for it.
func (s *sessionState) keeper() (ks KeeperStatus) {
	path := KeeperPath(s.spec.RuntimeBase, s.spec.ID)
	if _, err := os.Stat(path); err == nil {
		if resp, err := ctl.Call(path, ctl.Request{Op: "status"}); err == nil {
			json.Unmarshal(resp.Data, &ks)
		}
	}
	s.mu.Lock()
	wanted := s.spec.Requests
	s.mu.Unlock()
	switch {
	case !wanted:
		ks.Requests = "off (agent_requests)"
	case ks.Requests == "":
		ks.Requests = "off: the process that asks is not there"
	}
	return ks
}

// describe keeps the files of /isolait/env current: at once after changed, and once a second for what the session
// notices by itself, such as a refused name. stop ends it and waits.
func (s *sessionState) describe(w *agentenv.Writer) (changed, stop func()) {
	kick, quit, done := make(chan struct{}, 1), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		failed := false
		for {
			if err := w.Update(s.about()); err != nil && !failed {
				failed = true
				fmt.Fprintf(os.Stderr, "the agent's view of the policy is out of date: %v\n", err)
			}
			select {
			case <-quit:
				return
			case <-kick:
			case <-tick.C:
			}
		}
	}()
	var once sync.Once
	return func() {
		select {
		case kick <- struct{}{}:
		default: // one is waiting already
		}
	}, func() { once.Do(func() { close(quit); <-done }) }
}

// AgentPolicy asks a session for what its agent is told.
func AgentPolicy(base, id string) (agentenv.Policy, error) {
	resp, err := ctl.Call(session.SocketPath(base, id), ctl.Request{Op: "agent-policy"})
	if err != nil {
		return agentenv.Policy{}, err
	}
	var p agentenv.Policy
	return p, json.Unmarshal(resp.Data, &p)
}
