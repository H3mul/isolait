package netd

import (
	"net/netip"
	"sync"
	"time"
)

// The granted table: every address the host resolver handed out for a name, with the names it was handed out for
// (the question name and the CNAME targets on the way) and when the grant lapses. At levels tool and safe a new
// connect is permitted only to an address in the table whose names are still allowed. A grant lapses on its
// lifetime, with a floor so a tool that resolves once and connects much later keeps working; an established
// connection is never cut when its grant lapses.
const (
	grantFloor = 300 * time.Second // the shortest lifetime a grant gets, whatever the answer's TTL says
	grantSlack = 30 * time.Second  // added to the lifetime
	maxGrants  = 4096              // addresses kept; the least recently granted are dropped first
	maxNames   = 16                // names kept per address
)

type grantEntry struct {
	names   []string
	expires time.Time
	at      time.Time // when the address was last granted, for eviction
}

type grantTable struct {
	mu  sync.Mutex
	m   map[netip.Addr]grantEntry
	now func() time.Time // the clock; tests replace it
}

func newGrantTable() *grantTable {
	return &grantTable{m: map[netip.Addr]grantEntry{}, now: time.Now}
}

// add records a reply's addresses for names with the reply's TTL. A later grant of an address extends its lifetime
// and adds its names.
func (g *grantTable) add(addrs []netip.Addr, names []string, ttl uint32) {
	if len(addrs) == 0 {
		return
	}
	now := g.now()
	life := time.Duration(ttl) * time.Second
	if life < grantFloor {
		life = grantFloor
	}
	expires := now.Add(life + grantSlack)

	g.mu.Lock()
	defer g.mu.Unlock()
	for _, a := range addrs {
		e := g.m[a]
		for _, n := range names {
			if len(e.names) < maxNames && !contains(e.names, n) {
				e.names = append(e.names, n)
			}
		}
		if expires.After(e.expires) {
			e.expires = expires
		}
		e.at = now
		g.m[a] = e
	}
	g.evict(now)
}

// evict keeps the table within maxGrants: lapsed grants first, then the least recently granted. Caller holds mu.
func (g *grantTable) evict(now time.Time) {
	if len(g.m) <= maxGrants {
		return
	}
	for a, e := range g.m {
		if !now.Before(e.expires) {
			delete(g.m, a)
		}
	}
	for len(g.m) > maxGrants {
		var oldest netip.Addr
		var when time.Time
		first := true
		for a, e := range g.m {
			if first || e.at.Before(when) {
				oldest, when, first = a, e.at, false
			}
		}
		delete(g.m, oldest)
	}
}

// lookup returns the names an address was granted for (empty if never) and whether a grant for it is still live.
func (g *grantTable) lookup(a netip.Addr) (names []string, live bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e, ok := g.m[a]
	if !ok {
		return nil, false
	}
	return append([]string(nil), e.names...), g.now().Before(e.expires)
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
