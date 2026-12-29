package relay

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/pty"
	"github.com/H3mul/isolait/internal/term"
	"github.com/charmbracelet/x/ansi"
)

func press(col, row int) string { return fmt.Sprintf("\x1b[<0;%d;%dM", col, row) }
func let(col, row int) string   { return fmt.Sprintf("\x1b[<0;%d;%dm", col, row) }

// find says where text stands in rows, counted from 1.
func find(t *testing.T, rows []string, text string) (col, row int) {
	t.Helper()
	for i, l := range rows {
		if at := strings.Index(l, text); at >= 0 {
			return ansi.StringWidth(l[:at]) + 1, i + 1
		}
	}
	t.Fatalf("no %q in\n%s", text, strings.Join(rows, "\n"))
	return
}

func (r *ttyRelay) find(t *testing.T, text string) (col, row int) {
	t.Helper()
	return find(t, r.look(100, 30), text)
}

func (r *ttyRelay) click(t *testing.T, text string) {
	t.Helper()
	col, row := r.find(t, text)
	r.type_(press(col, row) + let(col, row))
}

// popup-mouse 1.1
func TestThePlacesOfButtons(t *testing.T) {
	var m mouse
	text := strings.Repeat("long text 日本 ", 12) + "\n\n" + button(barStyle.Render("[ 日本 (n) ]"), "n") + "  " + button("[ B ]", "\x1b[A\t") + "\n" +
		ansi.Truncate("x"+button("cut off here", "\r"), 6, "…")
	lines := boxLines("h", text, 60)
	drawn := m.take(lines)
	if b := strings.Join(drawn, "\n"); markRe.MatchString(b) || ansi.Strip(b) != ansi.Strip(strings.Join(lines, "\n")) {
		t.Errorf("%q", b)
	}
	want := []place{{2, 3, 15, "[ 日本 (n) ]", "n"}, {2, 17, 22, "[ B ]", "\x1b[A\t"}, {1, 4, 9, "cut …", "\r"}}
	if !reflect.DeepEqual(m.places, want) {
		t.Errorf("%+v", m.places)
	}
	if m.at(3, 2) == nil || m.at(14, 2) == nil || m.at(15, 2) != nil || m.at(2, 2) != nil || m.at(3, 1) != nil {
		t.Error("the edges of a button")
	}
}

// popup-mouse 1.1: whatever part of a box comes from the sandbox, it makes nothing that can be clicked.
func TestForeignTextMakesNoButton(t *testing.T) {
	evil := button("click", "y") + "\u009b121zclick\u009bz"
	g := &attach.Group{Scope: evil, Where: evil, Lines: []string{evil}}
	q := attach.Question{Title: evil, Lines: []string{evil}, Keeps: g, Ends: []string{evil}, Saved: []string{evil}, SavedIn: evil, For: evil}
	p := &popup{q: q, guard: time.Second, since: time.Unix(0, 0)}
	var m mouse
	count := func(what string, lines []string, want int) {
		t.Helper()
		if len(lines) == 0 {
			t.Errorf("%s: not drawn", what)
		}
		if m.take(lines); len(m.places) != want {
			t.Errorf("%s: %+v", what, m.places)
		}
	}
	count("question, too early", p.box(100, 60, time.Unix(0, 0)), 0)
	count("question", p.box(100, 60, time.Unix(9, 0)), 2)
	_, draw := resultLines(evil+"\n"+evil, 100, 60)
	count("result", draw(100, 60), 1)
	count("command", commandLines(plain(evil), dimStyle, 100, 60), 0)
	count("notice", (&notice{head: evil, lines: []string{evil}}).box(100, 60), 2)
	count("list", (&list{head: evil, names: []string{"a"}, rows: []Row{{Cells: []string{evil}}}}).box(100, 60), 3)
	e := newEditor()
	e.feed([]byte("r"))
	e.offer([]Suggestion{{Line: "ra", Word: evil, About: evil}, {Line: "rb", Word: evil, About: evil}, {Line: "r" + evil}})
	lines, _, _ := promptLines(&e, 100, 60)
	count("suggestions", lines, 2)
}

// popup-mouse 1.2
func TestMouseBecomesKeys(t *testing.T) {
	for in, want := range map[string]string{
		press(3, 9) + let(5, 9):                             "y",
		press(3, 9) + let(20, 9):                            "", // another button
		press(3, 9) + let(3, 8):                             "",
		press(3, 8) + let(3, 9):                             "",
		let(3, 9):                                           "",
		press(3, 9) + press(3, 8) + let(3, 9):               "",
		press(3, 9) + "\x1b[<32;4;9M" + let(4, 9):           "y", // moved a little
		"\x1b[<2;3;9M\x1b[<2;3;9m":                          "",  // the right button
		"\x1b[<0;3;9M\x1b[<2;3;9M\x1b[<0;3;9m":              "",
		"\x1b[<4;3;9M\x1b[<4;3;9m":                          "", // with Shift
		"\x1b[<35;3;9M\x1b[<66;3;9M\x1b[<67;3;9M":           "",
		"\x1b[<64;1;1M\x1b[<65;1;1M\x1b[<81;1;1M":           "\x1b[A|\x1b[B|\x1b[B",
		"a" + press(3, 9) + let(3, 9) + "b":                 "a|y|b",
		"\x1b" + press(3, 9) + let(3, 9):                    "\x1b|y",
		press(3, 9) + let(3, 9) + press(20, 9) + let(20, 9): "y|n",
		"\x1b[M yy\x1b[M#yy":                                "",
		"\x1b[32;3;9M\x1b[<0;3M\x1b[<999999999999;3;9M":     "",
		"\x1b[<0;0;0M\x1b[<0;0;0m":                          "",
		"\x1b[A\x1b[5~":                                     "\x1b[A\x1b[5~",
	} {
		m := &mouse{}
		m.take([]string{" " + button("allow", "y") + strings.Repeat(" ", 10) + button("deny", "n"), "last"})
		var got []string
		m.keys([]byte(in), 10, true, func(b []byte) bool { got = append(got, string(b)); return false })
		if strings.Join(got, "|") != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	m := &mouse{}
	m.take([]string{button("allow", "y")})
	n := 0
	m.keys([]byte(press(1, 10)+let(1, 10)+"yy"+press(1, 10)+let(1, 10)), 10, true, func([]byte) bool { n++; return true })
	if n != 1 {
		t.Errorf("%d pieces after the box was done", n)
	}
	m.keys([]byte("\x1b[<64;1;1M"), 10, false, func(b []byte) bool { t.Errorf("the wheel gave %q", b); return false })
}

// popup-mouse 2.1: clicks obey what holds for the keys.
func TestAnswerWithAClick(t *testing.T) {
	t.Parallel()
	r := newTTYRelay(t, nil)
	r.ask("1")
	r.waitShown(t, "keys work in")
	r.click(t, "Allow")
	col, row := r.find(t, "Allow")
	r.type_(press(col, row)) // too early, and let go when the buttons work
	r.waitShown(t, "Esc denies")
	r.type_(let(col, row))
	r.noFrame(t, attach.Answer, "answered by a click that began too early")
	never := map[string]string{
		"typing after":  press(col, row) + let(col, row) + "x",
		"typing before": "x" + press(col, row) + let(col, row),
		"twice":         press(col, row) + let(col, row) + press(col, row) + let(col, row),
		"let go beside": press(col, row) + let(col, row-1),
		"wheel":         "\x1b[<64;5;5M\x1b[<65;5;5M",
		"pasted":        "\x1b[200~" + press(col, row) + let(col, row) + "\x1b[201~",
	}
	for what, in := range never {
		r.type_(in)
		time.Sleep(aloneFor + 200*time.Millisecond)
		r.noFrame(t, attach.Answer, "answered: "+what)
	}
	r.type_(press(col, row))
	r.d.conn.SendJSON(attach.Ask, attach.Question{ID: "2", Title: "isolait allow port 3000", Lines: []string{"what it means"}})
	time.Sleep(testGuard + 200*time.Millisecond)
	r.type_(let(col, row)) // the button of the question before
	time.Sleep(aloneFor + 100*time.Millisecond)
	r.noFrame(t, attach.Answer, "a click over two questions")
	r.click(t, "Allow")
	if a := r.answer(t); a.ID != "2" || !a.Yes {
		t.Errorf("%+v", a)
	}
	r.ask("3")
	time.Sleep(testGuard + 100*time.Millisecond)
	r.click(t, "Deny")
	if a := r.answer(t); a.ID != "3" || a.Yes {
		t.Errorf("%+v", a)
	}
	r.type_("z")
	if f := r.d.frame(attach.Data); string(f.Payload) != "z" {
		t.Errorf("the agent got %q", f.Payload)
	}
}

// popup-mouse 1.3: the coordinates of a report in the oldest form are bytes that look like keys.
func TestReportsInPiecesAreNoKeys(t *testing.T) {
	for _, in := range []string{"\x1b[M |2", "\x1b[M| 2|2", "\x1b[|M  |y", "\x1b[<0;1;1|M", "\x1bP>|y|\x1b|\\", "\x1b]11;rgb:1/2|y\a"} {
		t.Run(fmt.Sprintf("%q", in), func(t *testing.T) {
			t.Parallel()
			r := newTTYRelay(t, nil)
			r.ask("1")
			r.waitShown(t, "Esc denies")
			for _, part := range strings.Split(in, "|") {
				r.type_(part)
				time.Sleep(aloneFor + 100*time.Millisecond)
			}
			r.noFrame(t, attach.Answer, "answered")
			r.type_("\x1b[A") // nobody waits for more
			time.Sleep(aloneFor + 100*time.Millisecond)
			r.type_("y")
			if a := r.answer(t); !a.Yes {
				t.Errorf("%+v", a)
			}
		})
	}
}

// popup-mouse 1.2, 2.2: suggestions and results in the session.
func TestClicksInTheLeaderPrompt(t *testing.T) {
	t.Parallel()
	r := newTTYRelay(t, func(string) string { return "one\ntwo" })
	offers := func(string) []Suggestion { return words("run ", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8") }
	r.offers.Store(&offers)
	r.type_(leader + ":run a")
	r.waitLook(t, "no suggestions", func(l []string) bool { return has(l, "1 of 8") })
	r.type_(strings.Repeat("\x1b[<64;5;5M", 5))
	r.waitLook(t, "the wheel does not move", func(l []string) bool { return has(l, "▸ a6") })
	for _, x := range []string{"a4", "a5", "a7", "a8"} { // below and above the marked one
		r.click(t, "  "+x+"  what")
		r.waitLook(t, "a click does not take "+x, func(l []string) bool { return has(l, "> run "+x) && !has(l, "of 8") })
		r.type_("\x7f")
		r.waitLook(t, "no suggestions again", func(l []string) bool { return has(l, "1 of 8") })
		r.type_(strings.Repeat("\x1b[A", 5))
		r.waitLook(t, "not moved", func(l []string) bool { return has(l, "▸ a6") })
	}
	select {
	case c := <-r.calls:
		t.Fatalf("a click ran %q", c)
	default:
	}
	r.type_("\t\r")
	if c := <-r.calls; c != "run a6" {
		t.Errorf("ran %q", c)
	}
	r.waitLook(t, "no result", func(l []string) bool { return has(l, "click here") })
	r.type_("\x1b[<35;5;5M\x1b[<64;5;5M" + press(1, 1) + let(1, 1))
	time.Sleep(100 * time.Millisecond)
	if !has(r.look(100, 30), "click here") {
		t.Error("the mouse closes a result from anywhere")
	}
	r.click(t, "click here")
	r.waitLook(t, "the result stays", func(l []string) bool { return !has(l, "click here") })
	r.type_("z")
	if f := r.d.frame(attach.Data); string(f.Payload) != "z" {
		t.Errorf("the agent got %q", f.Payload)
	}
}

// popup-mouse 2.2: on a line of blanks the arrows bring back past commands.
func TestNoButtonsOnABlankLine(t *testing.T) {
	e := newEditor("old")
	e.feed([]byte(" "))
	e.offer(words(" ", "a", "b"))
	lines, _, _ := promptLines(&e, 80, 24)
	var m mouse
	if m.take(lines); len(m.places) != 0 {
		t.Errorf("%+v", m.places)
	}
}

// popup-mouse 1.4: the terminal reports the mouse to isolait only while a box takes the keys, and then again as the agent wants.
func TestTheAgentKeepsItsMouse(t *testing.T) {
	t.Parallel()
	const own = term.MouseReset + "\x1b[?1000h\x1b[?1006h"
	for agent, back := range map[string]string{
		"":                               "",
		"\x1b[?1000h\x1b[?1003;1006h":    "\x1b[?1003h\x1b[?1006h",
		"\x1b[?1002h\x1b[?1015h":         "\x1b[?1002h\x1b[?1015h",
		"\x1b[?1003h\x1b[?1003l":         "",
		"\x1b[?1000h\x1bc":               "",
		"\x1b[?1006h\x1b[?1015l\x1b[?9h": "\x1b[?9h\x1b[?1006h",
	} {
		r := newTTYRelay(t, func(string) string { return "one\ntwo" })
		r.d.send(agent + "ready")
		r.waitShown(t, "ready")
		seen := 0
		next := func(what, want string) {
			t.Helper()
			eventually(t, fmt.Sprintf("%s for %q", what, agent), func() bool {
				i := strings.Index(r.shown.String()[seen:], want)
				if i >= 0 {
					seen += i + len(want)
				}
				return i >= 0
			})
		}
		r.type_(leader + ":")
		next("the mouse in the prompt", own)
		r.type_("x\r")
		next("the agent's while the command runs", term.MouseReset+back)
		next("the mouse in the result", own)
		r.d.send("\x1b[?1002h\x1b[?1006hlater")
		time.Sleep(50 * time.Millisecond)
		r.type_("q")
		next("what it wants by now", "later"+term.MouseReset+"\x1b[?1002h\x1b[?1006h")
		if rest := r.shown.String()[seen:]; strings.Contains(rest, "\x1b[?1000h") {
			t.Errorf("on again: %q", rest)
		}
	}
}

// popup-mouse 2.3: lists and notices on a terminal of their own, also two clicks in one read.
func TestClicksInListsAndNotices(t *testing.T) {
	t.Parallel()
	rows := []Row{{Cells: []string{"r-zero"}}, {Cells: []string{"r-one"}, Off: true}, {Cells: []string{"r-two"}}, {Cells: []string{"r-three"}}}
	open := func(show func(tty *os.File)) *ttyRelay {
		master, slave, err := pty.Open()
		if err != nil {
			t.Skipf("no pty here: %v", err)
		}
		pty.SetSize(master, 100, 30)
		r := &ttyRelay{master: master, shown: &syncBuf{}}
		go func() {
			b := make([]byte, 4096)
			for {
				n, err := master.Read(b)
				if err != nil {
					return
				}
				r.shown.Write(b[:n])
			}
		}()
		t.Cleanup(func() { master.Close(); slave.Close() })
		go show(slave)
		return r
	}
	type res struct {
		at  int
		err error
	}
	pick := func() (*ttyRelay, chan res) {
		c := make(chan res, 1)
		r := open(func(tty *os.File) { at, err := PickHere(tty, "head", []string{"name"}, rows); c <- res{at, err} })
		r.waitLook(t, "no list", func(l []string) bool { return has(l, "> r-zero") })
		time.Sleep(noticeGuard)
		return r, c
	}
	still := func(c chan res, what string) {
		t.Helper()
		select {
		case x := <-c:
			t.Fatalf("%s: %+v", what, x)
		case <-time.After(150 * time.Millisecond):
		}
	}

	r, c := pick()
	r.click(t, "r-one")
	r.waitLook(t, "a click does not select", func(l []string) bool { return has(l, "> r-one") })
	r.click(t, "r-one")
	still(c, "a row that is off")
	r.type_("\x1b[<65;1;1M\x1b[<65;1;1M\x1b[<64;1;1M")
	r.waitLook(t, "the wheel does not move", func(l []string) bool { return has(l, "> r-two") })
	col, row := r.find(t, "r-zero")
	r.type_(press(col, row) + let(col, row) + press(col, row) + let(col, row))
	if x := <-c; x.at != 0 || x.err != nil {
		t.Errorf("two clicks: %+v", x)
	}

	r, c = pick()
	col, row = r.find(t, "r-zero")
	r.type_("\x1b[<65;1;1M\x1b[<65;1;1M" + press(col, row) + let(col, row)) // the wheel moved on, so the click selects
	still(c, "a click after the wheel started the row that was selected before")
	r.click(t, "Enter")
	if x := <-c; x.at != 0 || x.err != nil {
		t.Errorf("Enter: %+v", x)
	}

	r, c = pick()
	r.click(t, "Esc")
	if x := <-c; x.err != ErrNoAnswer {
		t.Errorf("Esc: %+v", x)
	}
	r.waitShown(t, mouseOn)
	r.waitShown(t, term.MouseReset+"\x1b[?25h")

	for button, want := range map[string]error{"Enter continues": nil, "Ctrl-C starts nothing": ErrNoAnswer} {
		c := make(chan error, 1)
		r := open(func(tty *os.File) { c <- ShowHere(tty, "head", []string{"what"}) })
		r.waitLook(t, "no notice", func(l []string) bool { return has(l, button) })
		time.Sleep(noticeGuard)
		r.type_("\x1b[<35;5;5M\x1b[<65;5;5M")
		select {
		case <-c:
			t.Fatal("closed by the pointer")
		case <-time.After(150 * time.Millisecond):
		}
		r.click(t, button)
		if err := <-c; err != want {
			t.Errorf("%s: %v", button, err)
		}
	}

	asked := make(chan bool, 1)
	r = open(func(tty *os.File) {
		yes, _ := AskHere(tty, attach.Question{Title: "allow port 1"}, testGuard, func() bool { return true })
		asked <- yes
	})
	r.waitLook(t, "no question", func(l []string) bool { return has(l, "Allow") })
	r.click(t, "Allow") // too early
	r.waitLook(t, "the guard does not end", func(l []string) bool { return has(l, "Esc denies") })
	time.Sleep(aloneFor)
	select {
	case <-asked:
		t.Fatal("answered by an early click")
	default:
	}
	col, row = r.find(t, "Allow")
	r.type_(press(col, row))
	time.Sleep(100 * time.Millisecond)
	pty.SetSize(r.master, 90, 30)
	time.Sleep(100 * time.Millisecond)
	r.type_(let(col, row)) // begun before the size changed
	time.Sleep(aloneFor + 100*time.Millisecond)
	select {
	case <-asked:
		t.Fatal("answered by a click across a new size")
	default:
	}
	r.type_(press(col, row) + let(col, row))
	if !<-asked {
		t.Error("a click on Allow denies")
	}
}
