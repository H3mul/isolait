package daemon

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/ctl"
	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/session"
)

// maxChanges bounds the changes kept for status.
const maxChanges = 20

// EgressStatus is a session's egress policy as the daemon knows it, and the changes made since it started.
type EgressStatus struct {
	Level     string               `json:"level"`
	LevelFrom string               `json:"level_from,omitempty"`
	Learn     bool                 `json:"learn,omitempty"` // learn mode: records the names and connects of the session
	Providers []config.ProviderUse `json:"providers,omitempty"`
	Names     []string             `json:"names,omitempty"` // the tool set's host names
	Allow     []string             `json:"allow"`
	Deny      []string             `json:"deny"`
	Lent      []string             `json:"lent,omitempty"` // of Allow: opened for a secret tool with `direct`, until that ends
	Changes   []string             `json:"changes,omitempty"`
	Edits     int                  `json:"edits,omitempty"` // how often a command changed the level or denied something; an end of a time does not count
}

// newEgressStatus is the policy a session starts with.
func newEgressStatus(e config.EgressConfig) EgressStatus {
	level := e.Level
	if level == "" {
		level = string(netd.DefaultLevel)
	}
	return EgressStatus{Level: level, LevelFrom: e.LevelFrom, Learn: e.Learn, Providers: e.Providers, Names: e.Names,
		Allow: append([]string{}, e.Allow...), Deny: append([]string{}, e.Deny...)}
}

// changeEgress applies one `allow egress` or `deny egress` argument to the running engine. A level becomes the policy with
// allow, and deny lowers it (one level below the one named); host:NAME and cidr:RANGE add an allow or deny entry. The
// engine validates every value. An allow does not take back a denial, since a tool or a request of the agent can cause it;
// undeny does, of what was denied in this session, and only the typed command sends it. The new status is recorded only once the engine has accepted the change. The caller
// holds the session's lock.
func (s *sessionState) changeEgress(send func(line string) (string, error), id, verb, arg string) (EgressStatus, error) {
	cur, err := netd.ParseLevel(s.egress.Level)
	if err != nil {
		return s.egress, err
	}
	next := s.egress
	next.Allow = append([]string(nil), s.egress.Allow...)
	next.Deny = append([]string(nil), s.egress.Deny...)
	next.Lent = append([]string(nil), s.egress.Lent...)
	var cmd, what string
	switch {
	case verb == "revoke" && strings.HasPrefix(arg, "host:"): // the keeper takes back what a tool in the sandbox needed
		entry := strings.TrimPrefix(arg, "host:")
		if !slices.Contains(next.Lent, entry) { // the user allowed it in the meantime
			return s.egress, nil
		}
		next.Lent = slices.DeleteFunc(next.Lent, func(a string) bool { return a == entry })
		if s.limits.at("host", entry) != nil { // its time is not over
			s.egress = next
			return s.egress, nil
		}
		cmd, what = "egress-revoke "+entry, "revoke "+arg
		next.Allow = slices.DeleteFunc(next.Allow, func(a string) bool { return a == entry })
	case verb == "lend" && strings.HasPrefix(arg, "host:"): // the keeper opens it for a tool, unless it is open
		entry := strings.TrimPrefix(arg, "host:")
		if slices.Contains(next.Allow, entry) {
			if s.limits.at("host", entry) != nil && !slices.Contains(next.Lent, entry) { // it stays open for the tool when its time is over
				s.egress.Lent = append(next.Lent, entry)
			}
			return s.egress, nil
		}
		cmd, what = "egress-allow "+entry, "allow "+arg
		next.Allow, next.Lent = append(next.Allow, entry), append(next.Lent, entry)
	case verb == "undeny" && strings.HasPrefix(arg, "host:") || verb == "undeny" && strings.HasPrefix(arg, "cidr:"): // typed by the user
		entry := ruleText(arg[strings.IndexByte(arg, ':')+1:])
		if !slices.Contains(s.denied, entry) {
			return s.egress, nil
		}
		cmd, what = "egress-undeny "+entry, "take back the denial of "+arg
		next.Deny = slices.DeleteFunc(next.Deny, func(a string) bool { return ruleText(a) == entry })
	case verb != "allow" && verb != "deny":
		return s.egress, fmt.Errorf("unknown egress change %q", verb)
	case isLevelName(arg):
		want, _ := netd.ParseLevel(arg)
		if verb == "allow" {
			if want == cur {
				return s.egress, nil
			}
			cmd, next.Level = "egress-set "+arg, arg
		} else {
			below, ok := want.Below()
			if !ok {
				return s.egress, fmt.Errorf("%s is the lowest level and cannot be denied", want)
			}
			if cur.Rank() < want.Rank() {
				return s.egress, nil // already narrower than want
			}
			cmd, next.Level = "egress-set "+string(below), string(below)
		}
		what = "level " + next.Level
	case strings.HasPrefix(arg, "host:") || strings.HasPrefix(arg, "cidr:"):
		entry := arg[strings.IndexByte(arg, ':')+1:]
		if verb == "allow" {
			cmd = "egress-allow " + entry
			next.Allow = appendUnique(next.Allow, entry)
			next.Lent = slices.DeleteFunc(next.Lent, func(a string) bool { return a == entry })
			if slices.Contains(s.egress.Allow, entry) { // a revoke removes every entry of that name, so there must be one
				cmd = ""
			}
		} else {
			if !slices.Contains(ruleTexts(next.Deny), ruleText(entry)) {
				cmd = "egress-deny " + entry
				next.Deny = append(next.Deny, entry)
			}
		}
		what = verb + " " + arg
	default:
		return s.egress, fmt.Errorf("%q is not an egress level (tool, safe, internet or lan), a provider name, host:NAME or cidr:RANGE", arg)
	}
	if cmd != "" {
		if _, err := send(cmd); err != nil {
			return s.egress, err
		}
	}
	switch {
	case verb == "undeny":
		s.denied = without(s.denied, ruleText(arg[strings.IndexByte(arg, ':')+1:]))
	case verb == "deny" && cmd != "" && !isLevelName(arg):
		s.denied = append(s.denied, ruleText(arg[strings.IndexByte(arg, ':')+1:]))
	}
	next.note(time.Now(), verb+" egress", arg)
	if verb == "deny" || verb == "undeny" || isLevelName(arg) {
		next.Edits++
	}
	s.egress = next
	fmt.Fprintf(os.Stderr, "egress: session %s: %s: now %s, %d allowed, %d denied\n", id, what, s.egress.Level, len(s.egress.Allow), len(s.egress.Deny))
	return s.egress, nil
}

// ruleText is an entry as the engine writes it: two spellings of one host are one rule.
func ruleText(entry string) string {
	if r, err := netd.ParseRule(entry); err == nil {
		return r.Text
	}
	return entry
}

func ruleTexts(entries []string) (out []string) {
	for _, e := range entries {
		out = append(out, ruleText(e))
	}
	return out
}

func isLevelName(s string) bool {
	_, err := netd.ParseLevel(s)
	return err == nil
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// EgressChange asks the running session's daemon to apply an `allow egress` or `deny egress` argument.
func EgressChange(base, id, verb, arg string) (EgressStatus, error) {
	return EgressFor(base, id, verb, arg, 0)
}

// EgressFor is EgressChange for an allow that ends after d; with 0 it has no limit.
func EgressFor(base, id, verb, arg string, d time.Duration) (EgressStatus, error) {
	resp, err := ctl.Call(session.SocketPath(base, id), ctl.Request{Op: "egress", Args: []string{verb, arg, d.String()}})
	if err != nil {
		return EgressStatus{}, err
	}
	var st EgressStatus
	return st, json.Unmarshal(resp.Data, &st)
}

// LearnLog returns a session's learn-mode recording, most recent first. It fails for a session that is not in learn
// mode.
func LearnLog(base, id string) ([]netd.Learned, error) {
	resp, err := ctl.Call(session.SocketPath(base, id), ctl.Request{Op: "egress-learn"})
	if err != nil {
		return nil, err
	}
	var recs []netd.Learned
	return recs, json.Unmarshal(resp.Data, &recs)
}
