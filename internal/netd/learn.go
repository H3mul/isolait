package netd

import (
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"
)

// maxLearned bounds a learn-mode recording (names and connects together): the least recently seen entry is dropped.
const maxLearned = 1024

// Learned is one entry of a learn-mode recording: a DNS name the sandbox asked (Kind "dns") or an address and port it
// connected to (Kind "connect"). Tool and Safe are the verdicts the tool and safe levels would have given: "allowed",
// or "refused: why". The recording lives in the engine's memory and goes away with the session.
type Learned struct {
	Kind     string    `json:"kind"`
	What     string    `json:"what"`           // the name, or addr:port
	Name     string    `json:"name,omitempty"` // connect: the name the address was handed out for, if any
	Addrs    []string  `json:"addrs,omitempty"`
	Count    int       `json:"count"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	BytesOut int64     `json:"bytes_out,omitempty"` // connect: guest to host
	BytesIn  int64     `json:"bytes_in,omitempty"`  // connect: host to guest
	Tool     string    `json:"tool"`
	Safe     string    `json:"safe"`
}

// recorder keeps the bounded learn-mode table. A nil recorder records nothing.
type recorder struct {
	mu  sync.Mutex
	m   map[string]*Learned
	now func() time.Time
}

func newRecorder() *recorder { return &recorder{m: map[string]*Learned{}, now: time.Now} }

// entry returns the entry for kind and what, creating it (and dropping the least recently seen when the table is
// full) and counting one more sighting. The caller holds mu.
func (r *recorder) entry(kind, what string, now time.Time) *Learned {
	key := kind + " " + what
	l, ok := r.m[key]
	if !ok {
		if len(r.m) >= maxLearned {
			var oldest string
			var when time.Time
			first := true
			for k, v := range r.m {
				if first || v.Last.Before(when) {
					oldest, when, first = k, v.Last, false
				}
			}
			delete(r.m, oldest)
		}
		l = &Learned{Kind: kind, What: what, First: now}
		r.m[key] = l
	}
	l.Count++
	l.Last = now
	return l
}

// dns records one answered query: the name and the addresses the answer handed out.
func (r *recorder) dns(name string, addrs []netip.Addr, tool, safe string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.entry("dns", name, r.now())
	l.Addrs = l.Addrs[:0]
	for _, a := range addrs {
		l.Addrs = append(l.Addrs, a.String())
	}
	l.Tool, l.Safe = tool, safe
}

// connect records one connect attempt to addr:port, reached through name (empty for a direct address).
func (r *recorder) connect(addr netip.Addr, port uint16, name, tool, safe string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.entry("connect", addr.String()+":"+strconv.Itoa(int(port)), r.now())
	l.Name = name
	l.Tool, l.Safe = tool, safe
}

// bytes adds the bytes one connection carried, once it has ended, to the entry for addr:port.
func (r *recorder) bytes(addr netip.Addr, port uint16, out, in int64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if l, ok := r.m["connect "+addr.String()+":"+strconv.Itoa(int(port))]; ok {
		l.BytesOut += out
		l.BytesIn += in
	}
}

// snapshot returns every entry, the most recently seen first.
func (r *recorder) snapshot() []Learned {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Learned, 0, len(r.m))
	for _, l := range r.m {
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Last.Equal(out[j].Last) {
			return out[i].Last.After(out[j].Last)
		}
		return out[i].What < out[j].What
	})
	return out
}

// learnDNS, learnConnect and learnBytes are the engine's hooks; each does nothing unless learn mode is on.
func (e *Engine) learnDNS(name string, addrs []netip.Addr) {
	if e.learn == nil {
		return
	}
	p := e.cfg.Policy
	e.learn.dns(name, addrs, p.verdictName(name, LevelTool), p.verdictName(name, LevelSafe))
}

func (e *Engine) learnConnect(dst netip.Addr, port uint16, names []string, live bool) {
	if e.learn == nil {
		return
	}
	p := e.cfg.Policy
	bound := ""
	if len(names) > 0 {
		bound = names[0]
	}
	e.learn.connect(dst, port, bound, p.verdictConnect(dst, names, live, LevelTool), p.verdictConnect(dst, names, live, LevelSafe))
}

func (e *Engine) learnBytes(dst netip.Addr, port uint16, out, in int64) {
	e.learn.bytes(dst, port, out, in)
}

// Learned returns the learn-mode recording (nil when learn mode is off), most recent first.
func (e *Engine) Learned() []Learned { return e.learn.snapshot() }
