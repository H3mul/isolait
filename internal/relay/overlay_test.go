package relay

import (
	"encoding/json"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/pty"
	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/vt"
)

// look is what the user's terminal shows now, by a terminal emulator that got all the relay wrote.
func (r *ttyRelay) look(cols, rows int) []string {
	e := vt.NewEmulator(cols, rows)
	go func() {
		b := make([]byte, 100)
		for {
			if _, err := e.Read(b); err != nil {
				return
			}
		}
	}()
	defer e.Close()
	e.Write([]byte(r.shown.String()))
	lines := strings.Split(ansi.Strip(e.Render()), "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " ")
	}
	return lines
}

func (r *ttyRelay) waitLook(t *testing.T, what string, ok func(rows []string) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok(r.look(100, 30)) {
		if time.Now().After(deadline) {
			t.Fatalf("%s; the terminal shows:\n%s", what, strings.Join(r.look(100, 30), "\n"))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func has(rows []string, text string) bool { return strings.Contains(strings.Join(rows, "\n"), text) }

func (r *ttyRelay) ask(id string) {
	r.d.conn.SendJSON(attach.Ask, attach.Question{ID: id, Title: "The agent asks for port 3000", Lines: []string{"what it means"}})
}

func (r *ttyRelay) answer(t *testing.T) attach.AnswerMsg {
	t.Helper()
	var a attach.AnswerMsg
	json.Unmarshal(r.d.frame(attach.Answer).Payload, &a)
	return a
}

// fill draws a full screen as an agent would, and leaves the cursor in it.
func fill() string {
	var b strings.Builder
	for i := 1; i <= 30; i++ {
		fmt.Fprintf(&b, "\x1b[%d;1H\x1b[3%dmagent row %d 日本\x1b[0m", i, i%8, i)
	}
	return b.String() + "\x1b[10;5H"
}

// agent-requests 1.1, 1.2: on both screens the agent stays visible above an overlay, and its screen is afterwards as it was.
func TestOverlayOverTheAgentAndBack(t *testing.T) {
	for name, start := range map[string]string{"normal": "\x1b[H", "alternate": "\x1b[?1049h\x1b[5;20r\x1b[?6h\x1b[?6l"} {
		t.Run(name, func(t *testing.T) {
			r := newTTYRelay(t, func(string) string { return "one\ntwo\nthree" })
			r.d.send(start + fill())
			r.waitLook(t, "no agent", func(l []string) bool { return l[29] == "agent row 30 日本" })
			before := r.look(100, 30)
			same := func(n int) func([]string) bool {
				return func(l []string) bool { return strings.Join(l[:n], "\n") == strings.Join(before[:n], "\n") }
			}

			r.type_(leader + ":status")
			r.waitLook(t, "the prompt covers more than the last row", func(l []string) bool { return l[29] == ":status" && same(29)(l) })
			r.type_("\r")
			r.waitLook(t, "no result of several rows", func(l []string) bool { return has(l[24:], "two") && has(l[24:], "three") && same(24)(l) })
			r.d.send("\x1b[12;1Hmeanwhile")
			time.Sleep(50 * time.Millisecond)
			if has(r.look(100, 30), "meanwhile") {
				t.Error("the agent draws while an overlay is open")
			}
			r.type_(leader + ":again") // the next command closes the result
			r.waitLook(t, "no prompt over a result", func(l []string) bool { return l[29] == ":again" && !has(l, "three") })
			r.type_("\r")
			r.waitLook(t, "no second result", func(l []string) bool { return has(l[24:], "three") })
			r.type_("q")
			r.waitLook(t, "the screen did not come back", func(l []string) bool {
				return has(l, "meanwhile") && same(11)(l) && l[29] == before[29] && l[25] == before[25]
			})

			r.ask("1")
			r.waitLook(t, "no question", func(l []string) bool { return has(l[20:], "port 3000") && has(l[20:], "what it means") && same(11)(l) })
			r.d.conn.SendJSON(attach.Ask, attach.Question{}) // taken back
			r.waitLook(t, "the question stays", func(l []string) bool { return l[29] == before[29] && l[24] == before[24] })
			if n := strings.Count(r.shown.String(), "\a"); n != 1 {
				t.Errorf("%d bells", n)
			}
		})
	}
}

// 1.3: what the user types when a question appears neither answers it nor reaches the agent.
func TestAQuestionIsNotAnsweredByAccident(t *testing.T) {
	r := newTTYRelay(t, nil)
	r.ask("1")
	r.waitShown(t, "keys work in")
	r.type_("\x1b[C\r") // the right keys, too early
	r.noFrame(t, attach.Answer, "answered while the keys were off")
	r.waitShown(t, "Enter confirms")
	r.type_("yes y\r\n \r\x1b[200~\x1b[C\r\x1b[201~\x1b[<0;5;5M\x1b[57;1u\x1b[1;1:3C\x1b\r")
	r.noFrame(t, attach.Answer, "answered without a choice")
	r.type_("\x1b[C")
	r.noFrame(t, attach.Answer, "answered without a confirmation")
	r.type_(leader + ":")
	r.waitLook(t, "the leader prompt closed the question", func(l []string) bool { return has(l, "Enter confirms") })
	r.type_("\x1b[D\x1b[C\r")
	r.noFrame(t, attach.Answer, "picked and confirmed in one piece, as a paste would be")
	r.type_("\r")
	if a := r.answer(t); a.ID != "1" || !a.Yes {
		t.Errorf("%+v", a)
	}
	r.type_("z")
	if f := r.d.frame(attach.Data); string(f.Payload) != "z" {
		t.Errorf("the agent got %q, and only z was meant for it", f.Payload)
	}

	for in, yes := range map[string]bool{"\x1bOD\r": false, "\x1bOC\r": true, "\t\r": false, "\t\t\x1b[13u": true} {
		r.ask(in)
		time.Sleep(testGuard + 100*time.Millisecond)
		i := strings.LastIndexAny(in, "\r\x1b")
		r.type_(in[:i])
		time.Sleep(100 * time.Millisecond) // a read of its own
		r.type_(in[i:])
		if a := r.answer(t); a.ID != in || a.Yes != yes {
			t.Errorf("%q: %+v", in, a)
		}
	}
	r.ask("5")
	r.type_(leader + "d")
	if res := <-r.res; !res.Detached {
		t.Errorf("leader, d while a question is open: %+v", res)
	}
}

// A paste under way when the question appears, and one under way when it goes, must not turn into typed keys.
func TestAPasteAcrossAQuestion(t *testing.T) {
	r := newTTYRelay(t, nil)
	r.d.send("\x1b[?2004h.")
	r.waitShown(t, ".")
	r.type_("\x1b[200~one")
	got := string(r.d.frame(attach.Data).Payload)
	for !strings.HasSuffix(got, "one") {
		got += string(r.d.frame(attach.Data).Payload)
	}
	r.ask("1")
	r.waitShown(t, "keys work in")
	r.type_("two\r")
	time.Sleep(50 * time.Millisecond)
	r.d.conn.SendJSON(attach.Ask, attach.Question{})
	r.waitLook(t, "the question stays", func(l []string) bool { return !has(l, "port 3000") })
	r.type_("three\r\x1b[201~z")
	for !strings.HasSuffix(got, "z") {
		got += string(r.d.frame(attach.Data).Payload)
	}
	if got != "\x1b[200~one\x1b[201~z" {
		t.Errorf("the agent got %q", got)
	}
}

func TestAQuestionWaitsForThePromptAndForRoom(t *testing.T) {
	r := newTTYRelay(t, nil)
	r.type_(leader + ":sta")
	r.waitLook(t, "no prompt", func(l []string) bool { return l[29] == ":sta" })
	r.ask("1")
	time.Sleep(50 * time.Millisecond)
	if has(r.look(100, 30), "port 3000") {
		t.Error("the question took the prompt away")
	}
	r.type_("\x03")
	r.waitLook(t, "no question", func(l []string) bool { return has(l, "port 3000") })
	size := func(cols, rows int) {
		pty.SetSize(r.master, cols, rows)
		r.winch <- syscall.SIGWINCH
		r.d.frame(attach.Resize)
	}
	size(30, 30)
	r.type_("abc")
	if f := r.d.frame(attach.Data); string(f.Payload) != "abc" {
		t.Errorf("a question that does not fit keeps the keyboard: %q", f.Payload)
	}
	size(100, 30)
	n := strings.Count(r.shown.String(), "keys work in")
	eventually(t, "the question to come back", func() bool { return strings.Count(r.shown.String(), "keys work in") > n || n > 1 })
}

func TestBoxCutsTheExplanationFirst(t *testing.T) {
	p := &popup{q: attach.Question{Title: "title\x1b[2J\u202e", Lines: []string{"first", "second"}}, since: time.Now()}
	for _, c := range []struct {
		cols, rows int
		want, not  string
	}{{80, 24, "second", "larger"}, {80, 6, "larger", "second"}, {34, 9, "title", "\x1b[2J"}} {
		b := strings.Join(p.box(c.cols, c.rows, p.since), "\n")
		if !strings.Contains(b, c.want) || strings.Contains(b, c.not) || !strings.Contains(b, "Refuse") || !strings.Contains(b, "Allow") {
			t.Errorf("%dx%d:\n%s", c.cols, c.rows, b)
		}
		for _, l := range strings.Split(b, "\n") {
			if ansi.StringWidth(l) > c.cols {
				t.Errorf("%dx%d: a row of %d", c.cols, c.rows, ansi.StringWidth(l))
			}
		}
	}
	if p.box(33, 24, p.since) != nil || p.box(80, 5, p.since) != nil {
		t.Error("shown without room for the answers")
	}
}

// 1.1: output that would stop or break the copy of the screen changes nothing for the session.
func TestHostileOutputDoesNotStopTheTerminal(t *testing.T) {
	r := newTTYRelay(t, nil)
	r.d.send("x\x1b[99999999999999999999b\x1b[9999\n9999999999999999X\x1b[99999999999999999999I" + strings.Repeat("e"+strings.Repeat("\u0301", 1000), 20))
	r.d.send("still here")
	r.waitShown(t, "still here")
	r.ask("1")
	r.waitShown(t, "keys work in")

	s := newScreen(10, 3)
	s.run(func(*vt.Emulator) { panic("a bug in the emulator") })
	<-s.gone
	start := time.Now()
	for range 200 {
		s.write([]byte("x"))
	}
	if s.rows() != nil || time.Since(start) > 2*time.Second {
		t.Errorf("a broken copy: %v after %v", s.rows(), time.Since(start))
	}
	s = newScreen(10, 3)
	block := make(chan struct{})
	defer close(block)
	s.run(func(*vt.Emulator) { <-block })
	if start = time.Now(); s.rows() != nil || time.Since(start) > 2*time.Second {
		t.Errorf("a stuck copy holds an overlay up for %v", time.Since(start))
	}
}

// The copy follows the agent from one screen to the other and back.
func TestTheCopyFollowsBothScreens(t *testing.T) {
	r := newTTYRelay(t, nil)
	r.d.send("\x1b[Hbelow\x1b[?1049h\x1b[Hfull\x1b[?1049l\x1b[2;1Hlast")
	r.waitLook(t, "no output", func(l []string) bool { return l[1] == "last" })
	r.type_(leader + ":x")
	r.waitLook(t, "the copy shows the wrong screen", func(l []string) bool { return l[0] == "below" && l[29] == ":x" })
}

func TestShortNumbers(t *testing.T) {
	for in, want := range map[string]string{
		"ś123456":                       "ś123456",
		"a12345\x1b[12345;6789b99999":   "a12345\x1b[123;678b99999",
		"\x1b[?1049h\x1b[38;2;255;0;9m": "\x1b[?1049h\x1b[38;2;255;0;9m",
		"\x1b[12\n345b":                 "\x1b[12\n3b",
		"\x9b12345b":                    "\x9b123b",
	} {
		if got := string(shortNumbers([]byte(in))); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// A sequence that would keep the emulator busy for ever costs nothing, not even the copy.
func TestAHugeCountLeavesTheCopy(t *testing.T) {
	s := newScreen(20, 2)
	s.write([]byte("a\x1b[99999999999999999999b"))
	if r := s.rows(); r == nil || !strings.Contains(r[0], "a") {
		t.Errorf("no copy: %q", r)
	}
}
