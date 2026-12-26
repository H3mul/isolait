package netd

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// maxRefusals bounds the refusal table: the least recently seen entry is dropped to make room. refusalsShown is how many
// of the most recent a status shows; `refusals N` asks for another number.
const (
	maxRefusals   = 256
	refusalsShown = 5
)

// Refusal is one name or address the policy refused, with how often and when, why, and the command that would allow it
// (empty when no allow entry would help, as for a deny).
type Refusal struct {
	Kind    string    `json:"kind"`              // dns (a name refused by the gateway) or connect (an address refused)
	What    string    `json:"what"`              // the name or the address
	Count   int       `json:"count"`             // how many times it was refused
	First   time.Time `json:"first"`             // the first refusal
	Last    time.Time `json:"last"`              // the most recent refusal
	Reason  string    `json:"reason"`            // why, in the policy's words
	Suggest string    `json:"suggest,omitempty"` // the command that would allow it
}

// refusalTable keeps the bounded set of refusals of one engine.
type refusalTable struct {
	mu  sync.Mutex
	m   map[string]*Refusal
	now func() time.Time
}

func newRefusalTable() *refusalTable {
	return &refusalTable{m: map[string]*Refusal{}, now: time.Now}
}

// record counts one refusal of what. An existing entry keeps its first time and gets the latest reason and command.
func (t *refusalTable) record(kind, what, reason, suggest string) {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	key := kind + " " + what
	r, ok := t.m[key]
	if !ok {
		if len(t.m) >= maxRefusals {
			t.dropLeastRecent()
		}
		r = &Refusal{Kind: kind, What: what, First: now}
		t.m[key] = r
	}
	r.Count++
	r.Last = now
	r.Reason = reason
	r.Suggest = suggest
}

// dropLeastRecent removes the entry seen longest ago. Caller holds mu.
func (t *refusalTable) dropLeastRecent() {
	var oldest string
	var when time.Time
	first := true
	for k, r := range t.m {
		if first || r.Last.Before(when) {
			oldest, when, first = k, r.Last, false
		}
	}
	delete(t.m, oldest)
}

// Recent returns up to n refusals, the most recently seen first.
func (t *refusalTable) Recent(n int) []Refusal {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Refusal, 0, len(t.m))
	for _, r := range t.m {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Last.Equal(out[j].Last) {
			return out[i].Last.After(out[j].Last)
		}
		return out[i].What < out[j].What
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// nameFix is the command that would allow a refused name, or "" for a denied one.
func nameFix(name, why string) string {
	if why != "not in the tool set" {
		return ""
	}
	return "isolait allow egress host:" + name
}

// connectFix is the command that would allow a refused address, or "" when none would: a deny entry is the user's own
// statement, and an always-blocked address (the host, the gateway, metadata, loopback) cannot be allowed at all.
func connectFix(a netip.Addr, why string) string {
	for _, never := range []string{"denied by", "the sandbox gateway", "an address of the host", "IPv6"} {
		if strings.HasPrefix(why, never) {
			return ""
		}
	}
	if class, _ := classify(a); class == classPrivate || strings.HasPrefix(why, "direct address") {
		return "isolait allow egress cidr:" + a.String()
	}
	return ""
}
