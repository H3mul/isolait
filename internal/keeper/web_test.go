package keeper

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/agentenv"
)

// request-egress 1.1, 1.3: what is asked for, and what is refused without a question.
func TestHostsToOpen(t *testing.T) {
	p := agentenv.New()
	p.Egress = agentenv.Egress{Level: "tool", Allowed: []string{"open.example", "*.wide.example"}, Denied: []string{"bad.example"}}
	for _, c := range []struct{ in, open, text string }{
		{"a.example B.example a.example open.example", "a.example b.example", ""},
		{"open.example x.wide.example *.wide.example", "", "granted already"},
		{"someone.github.io *.docs.example", "someone.github.io *.docs.example", ""},
		{"*.ok.pages.dev", "*.ok.pages.dev", ""},
		{"a.example *.github.io", "", "anyone can publish"},
		{"a.example *.com", "", "top-level"},
		{"a.example bad.example", "", "No command would grant it"},
		{"a.example 192.168.1.5", "", "cidr:192.168.1.5"},
		{"a.example 8.8.8.8", "", "cidr:8.8.8.8"},
		{"localhost", "", "cannot be requested"},
		{"LOCALHOST", "", "cannot be requested"},
		{"localhost.", "", "cannot be requested"},
		{"a.example/x", "", "paths are not allowed"},
		{"a\u202e.example", "", "cannot be shown"},
	} {
		open, r := hostsToOpen(p, []string{"*.ok.pages.dev"}, strings.Fields(c.in))
		if c.text == "cannot be shown" {
			c.text = "not a name that can be shown"
		}
		if strings.Join(open, " ") != c.open || !strings.Contains(r.Text, c.text) || (open == nil) != (c.open == "") {
			t.Errorf("%s: %q %+v", c.in, open, r)
		}
	}
	if open, _ := hostsToOpen(p, nil, make([]string, maxHosts+1)); open != nil {
		t.Error("no limit")
	}
	p.Egress.Level = "internet"
	if open, r := hostsToOpen(p, nil, []string{"x.example", "*.x.example"}); open != nil || r.Code != 0 {
		t.Errorf("%q %+v", open, r)
	}
}

// request-egress 1.1: all or none, and nothing is denied on the way back.
func TestOpenAllOrNone(t *testing.T) {
	var sent []string
	change := func(fail string) func(verb, name string) error {
		sent = nil
		return func(verb, name string) error {
			sent = append(sent, verb+" "+name)
			if verb+" "+name == fail {
				return errors.New("no")
			}
			return nil
		}
	}
	if err := openAll(change("lend c"), nil, []string{"a", "b", "c"}); err == nil || !slices.Equal(sent, []string{"lend a", "lend b", "lend c", "revoke a", "revoke b"}) {
		t.Errorf("%v %q", err, sent)
	}
	if err := openAll(change(""), nil, []string{"a", "b"}); err != nil || !slices.Equal(sent, []string{"lend a", "lend b", "allow a", "allow b", "revoke a", "revoke b"}) {
		t.Errorf("%v %q", err, sent)
	}
	if err := openAll(change("lend c"), []string{"a"}, []string{"a", "b", "c"}); err == nil || !slices.Equal(sent, []string{"lend b", "lend c", "revoke b"}) {
		t.Errorf("a host that a tool opened: %v %q", err, sent)
	}
	if err := openAll(change(""), []string{"a"}, []string{"a", "b"}); err != nil || !slices.Equal(sent, []string{"lend b", "allow a", "allow b", "revoke b"}) {
		t.Errorf("%v %q", err, sent)
	}
}

// request-egress 1.2: only up, and never into private networks.
func TestLevelChange(t *testing.T) {
	for _, c := range [][3]string{{"tool", "safe", "GitHub"}, {"tool", "internet", "every public address, and send to it"}, {"safe", "internet", "every public"}} {
		if ch, r := levelChange(c[0], c[1]); ch == nil || !strings.Contains(ch.ends[0], c[2]) || ch.fix != "allow egress "+c[1] {
			t.Errorf("%q: %+v %+v", c, ch, r)
		}
	}
	for _, c := range [][3]string{{"internet", "safe", "granted already"}, {"lan", "internet", "granted already"}, {"lan", "lan", "granted already"}, {"tool", "lan", "allow egress lan"}, {"internet", "lan", "cannot be requested"}, {"tool", "tool", "only egress"}, {"tool", "npm", "only egress"}, {"", "safe", "no level"}} {
		if ch, r := levelChange(c[0], c[1]); ch != nil || !strings.Contains(r.Text, c[2]) || (r.Code == 0) != (c[2] == "granted already") {
			t.Errorf("%q: %+v %+v", c, ch, r)
		}
	}
}

func TestTyped(t *testing.T) {
	p := agentenv.New()
	p.Egress = agentenv.Egress{Level: "tool", Allowed: []string{"open.example"}, Denied: []string{"bad.example"}}
	for _, c := range [][3]string{{"host", "a.example open.example", "allow egress host:a.example"}, {"egress", "internet", "allow egress internet"}, {"host", "*.OK.pages.dev", "allow egress 'host:*.ok.pages.dev'"}, {"host", "open.example", ""}, {"host", "a.example bad.example", ""}, {"egress", "npm", ""}} {
		if fix, r := Typed(p, c[0], strings.Fields(c[1])); fix != c[2] || fix == "" && r.Text == "" {
			t.Errorf("%q: %q %+v", c, fix, r)
		}
	}
}
