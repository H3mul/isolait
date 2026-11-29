package netd

import (
	"encoding/binary"
	"strings"
	"testing"
)

// The DNS parsers read hostile input: the guest's queries and the host resolver's replies (which an attacker on
// the path or a poisoned resolver could shape). Their contract under fuzzing: never panic, never return a result
// that is out of bounds, and never grant more than the reply's bounded records allow.

func FuzzParseQuestion(f *testing.F) {
	f.Add(buildQuery(1, "api.example.test"))
	f.Add(buildQuery(2, "API.Example.TEST"))
	f.Add(buildQuery(3, strings.Repeat("x", 63)+".example"))
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) // no question
	f.Add(append(buildQuery(4, "a.example"), buildQuery(4, "b.example")[12:]...))
	pointer := buildQuery(5, "a.example")
	pointer[12] = 0xc0
	f.Add(pointer)
	f.Fuzz(func(t *testing.T, m []byte) {
		name, end, err := ParseQuestion(m)
		if err != nil {
			return
		}
		if end < 17 || end > len(m) {
			t.Fatalf("the question ends at %d of %d", end, len(m))
		}
		if len(name) > 254 {
			t.Fatalf("a %d-byte name from a %d-byte message", len(name), len(m))
		}
		if strings.ToLower(name) != name || strings.Contains(name, "..") {
			t.Fatalf("name %q is not folded or has an empty label", name)
		}
		// the reply the gateway would send is well formed too
		r := nxdomain(m, end)
		if len(r) != end || binary.BigEndian.Uint16(r[6:]) != 0 {
			t.Fatalf("NXDOMAIN for a parsed question is malformed: %d bytes", len(r))
		}
	})
}

func FuzzParseAnswer(f *testing.F) {
	f.Add(reply(7, "api.example.test", 0, withOwner(a("93.184.216.34"), "api.example.test", 120)))
	f.Add(reply(8, "www.example.test", 0,
		rec{owner: "www.example.test", typ: typeCNAME, ttl: 60, data: encodeName("edge.cdn.test")},
		withOwner(a("93.184.216.34"), "edge.cdn.test", 30)))
	f.Add(reply(9, "nope.example.test", 3))
	f.Add(reply(10, "loop.example.test", 0, rec{owner: "loop.example.test", typ: typeCNAME, ttl: 60, data: encodeName("loop.example.test")}))
	loop := reply(11, "api.example.test", 0, withOwner(a("1.2.3.4"), "api.example.test", 60))
	loop[12+len(encodeName("api.example.test"))+4] = 0xc0 // the answer's owner points at itself
	f.Add(loop)
	f.Fuzz(func(t *testing.T, resp []byte) {
		if len(resp) < 2 {
			return
		}
		// the id is taken from the reply, so the fuzzer reaches the record parsing and not only the id check
		id := binary.BigEndian.Uint16(resp)
		ans, err := parseAnswer(resp, id, "api.example.test")
		if err != nil {
			return
		}
		if len(ans.names) > maxChain+1 {
			t.Fatalf("%d names on a chain of at most %d", len(ans.names), maxChain+1)
		}
		if len(ans.addrs) > maxRecords {
			t.Fatalf("%d addresses from at most %d records", len(ans.addrs), maxRecords)
		}
		for _, n := range ans.names {
			if strings.ToLower(n) != n || len(n) > 255 {
				t.Fatalf("name %q from the chain is not folded or too long", n)
			}
		}
	})
}
