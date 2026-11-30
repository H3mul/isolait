package netd

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

const (
	maxDNSMessage   = 4096
	dnsIdle         = 5 * time.Second
	dnsExchangeTime = 5 * time.Second
	maxDNSInFlight  = 64
)

// Upstream resolves DNS queries with the host's resolver. The sandbox never learns its address: it only talks
// to the gateway.
type Upstream interface {
	// Exchange sends one DNS message and returns the response. tcp asks for the stream transport (the guest
	// itself used TCP, or retried after a truncated UDP answer).
	Exchange(ctx context.Context, query []byte, tcp bool) ([]byte, error)
}

// HostResolver forwards queries to the host's nameservers. With a path it re-reads that resolv.conf for every
// query, so a VPN or network change during a long session is followed; with fixed Servers it uses those.
type HostResolver struct {
	Servers []string // host:port, used when path is empty
	path    string
}

// NewHostResolver uses the nameservers in a resolv.conf (the host's /etc/resolv.conf in production). The file
// must name at least one nameserver now, or the session cannot resolve anything.
func NewHostResolver(path string) (*HostResolver, error) {
	servers, err := parseResolvConf(path)
	if err != nil {
		return nil, err
	}
	return &HostResolver{Servers: servers, path: path}, nil
}

func (h *HostResolver) servers() []string {
	if h.path != "" {
		if s, err := parseResolvConf(h.path); err == nil {
			return s
		}
	}
	return h.Servers // the last good list
}

func parseResolvConf(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	h := &HostResolver{}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			addr := f[1]
			if i := strings.Index(addr, "%"); i >= 0 { // a zone id on a link-local server
				addr = addr[:i]
			}
			h.Servers = append(h.Servers, net.JoinHostPort(addr, "53"))
		}
	}
	if len(h.Servers) == 0 {
		return nil, fmt.Errorf("no nameserver in %s", path)
	}
	return h.Servers, nil
}

// Exchange asks each nameserver in turn until one answers.
func (h *HostResolver) Exchange(ctx context.Context, q []byte, tcp bool) ([]byte, error) {
	var last error
	for _, srv := range h.servers() {
		var resp []byte
		var err error
		if tcp {
			resp, err = exchangeTCP(ctx, srv, q)
		} else {
			resp, err = exchangeUDP(ctx, srv, q)
		}
		if err == nil {
			return resp, nil
		}
		last = err
	}
	return nil, last
}

func exchangeUDP(ctx context.Context, server string, q []byte) ([]byte, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(dnsExchangeTime))
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func exchangeTCP(ctx context.Context, server string, q []byte) ([]byte, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(dnsExchangeTime))
	if err := writeFramed(c, q); err != nil {
		return nil, err
	}
	return readFramed(bufio.NewReader(c))
}

func writeFramed(w io.Writer, m []byte) error {
	buf := make([]byte, 2+len(m))
	binary.BigEndian.PutUint16(buf, uint16(len(m)))
	copy(buf[2:], m)
	_, err := w.Write(buf)
	return err
}

func readFramed(r *bufio.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < 12 || n > maxDNSMessage {
		return nil, errors.New("bad DNS message length")
	}
	m := make([]byte, n)
	_, err := io.ReadFull(r, m)
	return m, err
}

// validQuery accepts only a well-formed standard query: a header, not a response, opcode 0, at least one question.
func validQuery(m []byte) bool {
	if len(m) < 12 || len(m) > maxDNSMessage {
		return false
	}
	flags := binary.BigEndian.Uint16(m[2:4])
	qr := flags >> 15
	opcode := (flags >> 11) & 0xf
	return qr == 0 && opcode == 0 && binary.BigEndian.Uint16(m[4:6]) >= 1
}

// ParseQuestion reads the one question of a query: its name in lowercase, without a trailing dot, and the offset
// where the question section ends. Anything the filter cannot read exactly is an error: more or fewer than one
// question, a compression pointer inside the question, a label over 63 bytes, a name over 255, a character a name
// cannot carry (a dot inside a label would make two names look like one), or a truncated question.
func ParseQuestion(m []byte) (name string, end int, err error) {
	if len(m) < 12 {
		return "", 0, errors.New("the message is shorter than a header")
	}
	if binary.BigEndian.Uint16(m[4:6]) != 1 {
		return "", 0, errors.New("a query must carry exactly one question")
	}
	var b []byte
	wire := 1 // the terminating zero
	i := 12
	for {
		if i >= len(m) {
			return "", 0, errors.New("the question name runs past the message")
		}
		n := int(m[i])
		if n == 0 {
			break
		}
		if n&0xc0 == 0xc0 {
			return "", 0, errors.New("a compression pointer is not allowed in a question")
		}
		if n > 63 {
			return "", 0, errors.New("a label is longer than 63 bytes")
		}
		if i+1+n > len(m) {
			return "", 0, errors.New("the question name runs past the message")
		}
		if wire += n + 1; wire > 255 {
			return "", 0, errors.New("the question name is longer than 255 bytes")
		}
		if len(b) > 0 {
			b = append(b, '.')
		}
		for _, c := range m[i+1 : i+1+n] {
			if c <= 0x20 || c >= 0x7f || c == '.' {
				return "", 0, errors.New("the question name has a character a host name cannot carry")
			}
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			b = append(b, c)
		}
		i += 1 + n
	}
	if i+5 > len(m) { // the zero, then type and class
		return "", 0, errors.New("the question is truncated")
	}
	return string(b), i + 5, nil
}

// nxdomain answers a query whose name the gateway refuses: the header of the query with the answer flags set and
// RCODE 3, and the question echoed. end is where the question section ends (from ParseQuestion).
func nxdomain(q []byte, end int) []byte {
	resp := append([]byte(nil), q[:end]...)
	flags := binary.BigEndian.Uint16(q[2:4])
	binary.BigEndian.PutUint16(resp[2:], 0x8000|flags&0x7900|0x0080|3) // response, opcode and RD kept, RA, NXDOMAIN
	binary.BigEndian.PutUint32(resp[6:], 0)                            // no answer, authority or additional records
	return resp
}

// gatewayReply decides what the gateway does with a query before any upstream sees it. It returns the reply to
// send, if any, and whether to forward the query. A name the policy refuses is answered NXDOMAIN here, so it never
// reaches the host resolver; at the levels that filter names, a query the filter cannot read is dropped.
func (e *Engine) gatewayReply(q []byte) (reply []byte, forward bool) {
	p := e.cfg.Policy
	name, end, err := ParseQuestion(q)
	if err != nil {
		if p.FiltersNames() {
			e.cfg.Logf("dropped a DNS query the filter cannot read: %v", err)
			return nil, false
		}
		return nil, true
	}
	why := p.refusedName(name)
	if why == "" {
		return nil, true
	}
	e.cfg.Logf("refused DNS name %s: %s", name, why)
	fix := ""
	if why == "not in the tool set" {
		fix = "isolait allow egress host:" + name
	}
	e.refusals.record("dns", name, why, fix)
	return nxdomain(q, end), false
}

// Bounds on a reply the filter reads: its records, the CNAME chain it follows, and its name decompression.
const (
	maxRecords  = 512 // question, answer, authority and additional records together
	maxChain    = 8   // CNAME records followed from the question name
	maxPointers = 16  // compression pointers in one name
	typeA       = 1
	typeCNAME   = 5
)

// readName decodes the domain name at off in msg, following compression pointers, which must point backwards.
// It returns the name in lowercase and the offset just after the name where it was written.
func readName(msg []byte, off int) (name string, next int, err error) {
	var b []byte
	pos, pointers, total := off, 0, 1
	jumped := false
	for {
		if pos >= len(msg) {
			return "", 0, errors.New("a name runs past the message")
		}
		n := int(msg[pos])
		switch {
		case n == 0:
			if !jumped {
				next = pos + 1
			}
			return string(b), next, nil
		case n&0xc0 == 0xc0:
			if pos+2 > len(msg) {
				return "", 0, errors.New("a compression pointer runs past the message")
			}
			target := int(binary.BigEndian.Uint16(msg[pos:]) & 0x3fff)
			if !jumped {
				next, jumped = pos+2, true
			}
			if target >= pos {
				return "", 0, errors.New("a compression pointer does not point backwards")
			}
			if pointers++; pointers > maxPointers {
				return "", 0, errors.New("too many compression pointers in a name")
			}
			pos = target
		case n&0xc0 != 0:
			return "", 0, errors.New("a reserved label type")
		default:
			if pos+1+n > len(msg) {
				return "", 0, errors.New("a label runs past the message")
			}
			if total += n + 1; total > 255 {
				return "", 0, errors.New("a name is longer than 255 bytes")
			}
			if len(b) > 0 {
				b = append(b, '.')
			}
			for _, c := range msg[pos+1 : pos+1+n] {
				if c <= 0x20 || c >= 0x7f || c == '.' {
					return "", 0, errors.New("a name has a character a host name cannot carry")
				}
				if 'A' <= c && c <= 'Z' {
					c += 'a' - 'A'
				}
				b = append(b, c)
			}
			pos += 1 + n
		}
	}
}

// answer is what an upstream reply grants: the addresses it hands out for the question name through its CNAME
// chain, the names along that chain, and the smallest TTL of those addresses' records.
type answer struct {
	addrs []netip.Addr
	names []string
	ttl   uint32
}

// parseAnswer decodes the upstream reply to the query with the given id and question name. Only the records on
// the question name's CNAME chain are used; records for other owners are ignored, as an injected record for
// another name cannot grant anything.
func parseAnswer(resp []byte, id uint16, qname string) (answer, error) {
	var a answer
	if len(resp) < 12 || len(resp) > maxDNSMessage {
		return a, errors.New("the reply's size is out of bounds")
	}
	if binary.BigEndian.Uint16(resp) != id {
		return a, errors.New("the reply's id does not match the query")
	}
	flags := binary.BigEndian.Uint16(resp[2:])
	if flags&0x8000 == 0 {
		return a, errors.New("the reply is not a response")
	}
	qd, an := int(binary.BigEndian.Uint16(resp[4:])), int(binary.BigEndian.Uint16(resp[6:]))
	ns, ar := int(binary.BigEndian.Uint16(resp[8:])), int(binary.BigEndian.Uint16(resp[10:]))
	if qd+an+ns+ar > maxRecords {
		return a, errors.New("the reply has too many records")
	}
	off := 12
	for i := 0; i < qd; i++ {
		name, next, err := readName(resp, off)
		if err != nil || next+4 > len(resp) {
			return a, errors.New("the reply's question is malformed")
		}
		if name != qname {
			return a, errors.New("the reply answers another name")
		}
		off = next + 4
	}
	type record struct {
		owner    string
		typ      uint16
		ttl      uint32
		rdata    int // offset of the record data
		rdlength int
	}
	var recs []record
	for i := 0; i < an+ns+ar; i++ {
		owner, next, err := readName(resp, off)
		if err != nil || next+10 > len(resp) {
			return a, errors.New("a record is malformed")
		}
		r := record{owner: owner, typ: binary.BigEndian.Uint16(resp[next:]), ttl: binary.BigEndian.Uint32(resp[next+4:]), rdata: next + 10, rdlength: int(binary.BigEndian.Uint16(resp[next+8:]))}
		if r.rdata+r.rdlength > len(resp) {
			return a, errors.New("a record's data runs past the message")
		}
		off = r.rdata + r.rdlength
		if i < an {
			recs = append(recs, r)
		}
	}
	// follow the CNAME chain from the question name, in any record order
	chain := []string{qname}
	for changed := true; changed; {
		changed = false
		for _, r := range recs {
			if r.typ != typeCNAME || !contains(chain, r.owner) {
				continue
			}
			target, next, err := readName(resp, r.rdata)
			if err != nil || next > r.rdata+r.rdlength {
				return a, errors.New("a CNAME record is malformed")
			}
			if !contains(chain, target) {
				if len(chain) > maxChain {
					return a, errors.New("the CNAME chain is too long")
				}
				chain = append(chain, target)
				changed = true
			}
		}
	}
	a.names = chain
	for _, r := range recs {
		if r.typ != typeA || r.rdlength != 4 || !contains(chain, r.owner) {
			continue
		}
		addr, _ := netip.AddrFromSlice(resp[r.rdata : r.rdata+4])
		a.addrs = append(a.addrs, addr)
		if len(a.addrs) == 1 || r.ttl < a.ttl {
			a.ttl = r.ttl
		}
	}
	return a, nil
}

// relayAnswer checks an upstream reply to the guest's query q and records the addresses it hands out. It reports
// whether the reply may be forwarded: at the levels that filter names a reply that does not parse is dropped; at
// internet and lan it is forwarded as before, and only the recording is lost.
func (e *Engine) relayAnswer(q, resp []byte) bool {
	p := e.cfg.Policy
	name, _, err := ParseQuestion(q)
	if err == nil {
		var a answer
		if a, err = parseAnswer(resp, binary.BigEndian.Uint16(q), name); err == nil {
			p.grants.add(a.addrs, a.names, a.ttl)
			e.learnDNS(name, a.addrs)
			return true
		}
	}
	if p.FiltersNames() {
		e.cfg.Logf("dropped an upstream reply the filter cannot read: %v", err)
		return false
	}
	return true
}

// dnsUDP serves one guest flow: queries in, host-resolved answers out. Anything that is not a valid query is
// dropped; the number of queries in flight is bounded.
func (e *Engine) dnsUDP(c *gonet.UDPConn) {
	defer c.Close()
	var wg sync.WaitGroup
	defer wg.Wait()
	sem := make(chan struct{}, maxDNSInFlight)
	buf := make([]byte, maxDNSMessage+1)
	for {
		c.SetReadDeadline(time.Now().Add(dnsIdle))
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		q := append([]byte(nil), buf[:n]...)
		if !validQuery(q) {
			e.cfg.Logf("dropped a malformed DNS query (%d bytes)", n)
			continue
		}
		if reply, forward := e.gatewayReply(q); !forward {
			if reply != nil {
				c.Write(reply)
			}
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			continue // too many in flight: the guest will retry
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(context.Background(), dnsExchangeTime)
			defer cancel()
			resp, err := e.cfg.Upstream.Exchange(ctx, q, false)
			if err != nil {
				e.cfg.Logf("dns upstream: %v", err)
				return
			}
			if e.relayAnswer(q, resp) {
				c.Write(resp)
			}
		}()
	}
}

// dnsTCP serves a guest's DNS-over-TCP connection to the gateway: length-prefixed messages, one at a time.
func (e *Engine) dnsTCP(c *gonet.TCPConn) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		c.SetReadDeadline(time.Now().Add(dnsIdle))
		q, err := readFramed(r)
		if err != nil {
			return
		}
		if !validQuery(q) {
			e.cfg.Logf("dropped a malformed DNS query over tcp")
			return
		}
		if reply, forward := e.gatewayReply(q); !forward {
			if reply == nil || writeFramed(c, reply) != nil {
				return
			}
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), dnsExchangeTime)
		resp, err := e.cfg.Upstream.Exchange(ctx, q, true)
		cancel()
		if err != nil {
			e.cfg.Logf("dns upstream: %v", err)
			return
		}
		if !e.relayAnswer(q, resp) || writeFramed(c, resp) != nil {
			return
		}
	}
}
