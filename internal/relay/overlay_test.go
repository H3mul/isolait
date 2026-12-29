package relay

import (
	"encoding/json"
	"fmt"
	"strconv"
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
	draw(e, []byte(r.shown.String()), 0) // as a terminal does; the emulator alone repeats only ASCII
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
	r.d.conn.SendJSON(attach.Ask, attach.Question{ID: id, Title: "isolait allow port 3000", Lines: []string{"what it means"}})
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
			r.waitLook(t, "the prompt covers more than its box", func(l []string) bool {
				return strings.HasPrefix(l[28], "│ > status ") && has(l[27:], "─ isolait command ─") && same(27)(l)
			})
			r.type_("\r")
			r.waitLook(t, "no result of several rows", func(l []string) bool { return has(l[24:], "two") && has(l[24:], "three") && same(24)(l) })
			r.d.send("\x1b[12;1Hmeanwhile")
			time.Sleep(50 * time.Millisecond)
			if has(r.look(100, 30), "meanwhile") {
				t.Error("the agent draws while an overlay is open")
			}
			r.type_(leader + ":again") // the next command closes the result
			r.waitLook(t, "no prompt over a result", func(l []string) bool { return has(l[28:], "> again") && !has(l, "three") })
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

// agent-requests 1.3, popup-controls 2.1: what the user types when a question appears neither answers it nor reaches the agent.
func TestAQuestionIsNotAnsweredByAccident(t *testing.T) {
	r := newTTYRelay(t, nil)
	r.ask("1")
	r.waitShown(t, "keys work in")
	r.type_("y") // too early
	r.noFrame(t, attach.Answer, "answered while the keys were off")
	r.waitShown(t, "Esc denies")
	for _, in := range []string{"yes y\r\n \r", "\x1b[200~y\x1b[201~", "\x1by", "\x1b[121;1:3u", "\x1b[<0;5;5M", "\x1b[1;1:3C\r", "\x1b[C\r", "\x1b[C\x1b[13u"} {
		r.type_(in)
		time.Sleep(aloneFor + 200*time.Millisecond)
		r.noFrame(t, attach.Answer, "answered by "+strconv.Quote(in))
	}
	r.type_(leader + ":")
	r.waitLook(t, "the leader prompt closed the question", func(l []string) bool { return has(l, "Esc denies") })
	r.type_("y")
	if a := r.answer(t); a.ID != "1" || !a.Yes {
		t.Errorf("%+v", a)
	}
	r.type_("z")
	if f := r.d.frame(attach.Data); string(f.Payload) != "z" {
		t.Errorf("the agent got %q, and only z was meant for it", f.Payload)
	}
	for in, yes := range map[string]bool{"\x1b": false, "\x1b[27u": false, "\x1b[27;2;89~": true, "\x1bOD|\r": false, "\x1b|[C|\r": true, "\t|\t|\x1b[13u": true} {
		r.ask(in)
		time.Sleep(testGuard + 100*time.Millisecond)
		for _, part := range strings.Split(in, "|") {
			r.type_(part)
			time.Sleep(100 * time.Millisecond) // a read of its own
		}
		if a := r.answer(t); a.ID != in || a.Yes != yes {
			t.Errorf("%q: %+v", in, a)
		}
	}
	r.ask("5")
	r.type_("\x1b[92;5u" + "d")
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
	r.waitLook(t, "no prompt", func(l []string) bool { return has(l[28:], "> sta") })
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

// full-width-boxes 1.1, 1.2: every box is as wide as the terminal and no higher; a result is wrapped, and says how many lines are missing.
func TestBoxesUseTheWidth(t *testing.T) {
	word := strings.Repeat("0123456789", 21)
	texts := map[string]string{"one": "opened 3000", "long": strings.Repeat("some 日本 words ", 30) + "end", "several": "a\n" + word + "\nb\n  c", "first": word + word + "\nb\nc",
		"many": strings.Repeat("line\n", 70), "path": "/" + strings.Repeat("日本", 60), "none": ""}
	e := newEditor()
	e.feed([]byte("r"))
	e.offer([]Suggestion{{Line: "ra", Word: "ra", About: word + word}, {Line: "rb", Word: word, About: word}})
	for _, cols := range []int{34, 35, 80, 100, 200} {
		for rows := 60; rows > 2; rows-- {
			boxes := map[string][]string{"running": commandLines("> "+word+word, dimStyle, cols, rows),
				"notice": (&notice{head: word, lines: []string{word, "日本 " + word}}).box(cols, rows),
				"list":   (&list{head: word, names: []string{"a", "b"}, rows: []Row{{Cells: []string{word, "日本"}}}}).box(cols, rows)}
			boxes["prompt"], _, _ = promptLines(&e, cols, rows)
			if n := len(boxes["prompt"]); rows > 10 && n != 6 {
				t.Errorf("%dx%d: suggestions on %d rows", cols, rows, n)
			}
			for name, text := range texts {
				stay, draw := resultLines(text, cols, rows)
				boxes[name] = draw(cols, rows)
				var m mouse
				if m.take(boxes[name]); (len(m.places) == 1) != stay {
					t.Errorf("%s %dx%d: stays %v, %d buttons", name, cols, rows, stay, len(m.places))
				}
				flat := strings.NewReplacer("│", "", " ", "", "\n", "").Replace(ansi.Strip(strings.Join(boxes[name], "\n")))
				if whole := strings.NewReplacer(" ", "", "\n", "").Replace(text); rows == 60 && name != "many" && !strings.Contains(flat, whole) {
					t.Errorf("%s %dx%d: something is missing: %s", name, cols, rows, flat)
				}
			}
			for name, b := range boxes {
				if len(b) > rows {
					t.Errorf("%s: %d rows on %dx%d", name, len(b), cols, rows)
				}
				for _, l := range new(mouse).take(b) {
					if ansi.StringWidth(l) != cols {
						t.Errorf("%s %dx%d: a row of %d: %s", name, cols, rows, ansi.StringWidth(l), ansi.Strip(l))
					}
				}
			}
		}
	}
	for _, c := range []struct {
		text       string
		cols, rows int
		want       []string
	}{
		{"aaa\n" + word + "\nb\nc", 104, 7, []string{"aaa", "… 3 more; run it in a shell to read all of it"}},
		{"aaa\n" + word + "\nb\nc", 104, 8, []string{"aaa", word[:100], word[:100], word[:10], "… 2 more; run it in a shell to read all of it"}},
		{"aaa\n" + word + "\nb\nc", 104, 9, []string{"aaa", word[:100], word[:100], word[:10], "b", "c"}},
		{word + "\nb\nc", 104, 5, []string{word[:99] + "…", "… 2 more; run it in a shell to read all of it"}},
		{word + word, 104, 6, []string{word[:100], word[:99] + "…", "… more; run it in a shell to read all of it"}},
	} {
		_, draw := resultLines(c.text, c.cols, c.rows)
		b := draw(c.cols, c.rows)
		for i, w := range c.want {
			if got := strings.TrimSpace(strings.Trim(ansi.Strip(b[i+1]), "│")); got != w {
				t.Errorf("%dx%d, row %d: %q, want %q", c.cols, c.rows, i, got, w)
			}
		}
	}
}

// full-width-boxes 1.3: whatever the size was when a result came, it is whole at the size of now.
func TestResultFromASmallTerminal(t *testing.T) {
	_, draw := resultLines("one\ntwo\nthree", 80, 4)
	if b := draw(80, 4); len(b) != 3 || !strings.Contains(ansi.Strip(b[1]), "one | two | three") {
		t.Errorf("%q", b)
	}
	if b := draw(80, 30); len(b) != 5 || !strings.Contains(ansi.Strip(b[2]), "│ two ") {
		t.Errorf("%q", b)
	}
	if b := draw(80, 5); len(b) != 5 {
		t.Errorf("%q", b)
	}
	_, draw = resultLines(strings.Repeat("line\n", 300), 80, 4)
	if b := draw(34, 30); len(b) != 30 || !strings.Contains(ansi.Strip(b[28]), "… 273 more") {
		t.Errorf("%d rows, %q", len(b), b[len(b)-2])
	}
}

// full-width-boxes 1.3: a result, and a command that still runs, have the width of the terminal after a resize too.
func TestResultFollowsTheWindow(t *testing.T) {
	goOn := make(chan bool)
	long := strings.Repeat("word ", 30) + "end"
	r := newTTYRelay(t, func(string) string { <-goOn; return "first\n" + long })
	fits := func(what, start string, cols, rows int) {
		t.Helper()
		pty.SetSize(r.master, cols, rows)
		r.winch <- syscall.SIGWINCH
		r.d.frame(attach.Resize)
		eventually(t, what, func() bool {
			s := r.look(cols, rows)
			last := strings.TrimRight(s[rows-1], " ")
			return strings.HasPrefix(last, "╰") && strings.HasSuffix(last, "╯") && ansi.StringWidth(last) == cols && has(s, start) && (start != "first" || has(s, "end"))
		})
	}
	r.type_("\x1c:")
	r.waitShown(t, "isolait command")
	r.type_("st\r")
	r.call(t)
	fits("the running command, narrower", "> st", 60, 30)
	goOn <- true
	r.waitShown(t, "press a key")
	fits("the result, narrower", "first", 40, 30)
	fits("the result, wider", "first", 150, 30)
}

// popup-controls 1.1, 1.2: the settings go first, then the hint; the command, the counts and the answers stay whole.
func TestWhatTheBoxKeeps(t *testing.T) {
	long := "isolait allow write /workspaces/api/" + strings.Repeat("deep/", 12) + "end"
	p := &popup{q: attach.Question{Title: long + "\x1b[2J\u202e", Keeps: &attach.Group{Where: "~/dev/api", Lines: []string{"12 files added 日本"}}, Ends: []string{"the agent can write there"}, Saved: []string{"+ guard_open = ['dist']"}, SavedIn: "~/saved"}, since: time.Now()}
	now := p.since.Add(time.Minute)
	flat := func(b []string) string {
		return strings.NewReplacer("│", "", " ", "", "\n", "").Replace(ansi.Strip(strings.Join(b, "\n")))
	}
	for _, cols := range []int{200, 100, 80, 34} {
		seen := ""
		for rows := 40; rows > 0; rows-- {
			b := p.box(cols, rows, now)
			if b == nil {
				seen += "-"
				break
			}
			f := flat(b)
			if !strings.Contains(f, strings.ReplaceAll(long, " ", "")) || !strings.Contains(f, "persistent·~/dev/api12filesadded日本ephemeral·thissessiontheagentcanwritethere") || !strings.Contains(f, "[Deny(n)][Allow(y)]") || strings.Contains(strings.Join(b, ""), "\x1b[2J") {
				t.Errorf("%dx%d:\n%s", cols, rows, strings.Join(b, "\n"))
			}
			if !strings.Contains(b[0], "isolait permission request") {
				t.Errorf("no heading: %s", b[0])
			}
			for _, l := range b {
				if ansi.StringWidth(l) != cols || len(b) > rows {
					t.Errorf("%dx%d: %d rows, one of %d: %s", cols, rows, len(b), ansi.StringWidth(l), ansi.Strip(l))
				}
			}
			now := map[[2]bool]string{{true, true}: "s", {false, true}: "h", {false, false}: "b", {true, false}: "?"}[[2]bool{strings.Contains(f, "guard_open=['dist']"), strings.Contains(f, "Escdenies")}]
			if !strings.HasSuffix(seen, now) {
				seen += now
			}
		}
		if seen != "shb-" {
			t.Errorf("%d columns: what goes first: %s", cols, seen)
		}
	}
	if p.box(33, 24, now) != nil || p.box(80, 5, now) != nil {
		t.Error("shown without room for the answers")
	}
	faint := func(b []string, text string) bool {
		for _, l := range b {
			if i := strings.Index(l, text); i >= 0 {
				return strings.HasSuffix(l[:i], "\x1b[2m")
			}
		}
		return false
	}
	if b := p.box(80, 24, now); !faint(b, "Esc denies") || faint(b, "[ Deny") || faint(b, "[ Allow") || !faint(b, "only with --save · ~/saved") || !faint(b, "persistent · ") || !faint(b, "ephemeral · ") {
		t.Errorf("%q", b)
	}
	resultLines := func(text string, cols, rows int) ([]string, bool) {
		stay, draw := resultLines(text, cols, rows)
		return draw(cols, rows), stay
	}
	if b, stay := resultLines("one\ntwo", 60, 24); !stay || !strings.Contains(ansi.Strip(b[0]), "╭─ isolait command ─") {
		t.Errorf("%s", b[0])
	}
	if b, stay := resultLines("opened 3000", 60, 24); stay || len(b) != 3 {
		t.Errorf("%q", b)
	}
	if b, stay := resultLines("error: "+strings.Repeat("long ", 30)+"end", 60, 24); !stay || !has(b, "end") {
		t.Errorf("a long error is cut: %q", b)
	}
	if b, _ := resultLines("one\ntwo", 30, 24); len(b) != 1 || strings.Contains(b[0], "\x1b") {
		t.Errorf("%q", b)
	}
}

// popup-controls 2.1, 2.2: which keys answer, with a false clock. "|" is a pause of 100 ms, "_" one of a second.
func TestWhichKeysAnswer(t *testing.T) {
	run := func(in string, early bool) string {
		at := time.Unix(1000, 0)
		p := &popup{since: at, guard: 5 * time.Second}
		if !early {
			at = at.Add(6 * time.Second)
		}
		say := func(yes bool) string {
			if yes {
				return "allow"
			}
			return "deny"
		}
		wait := func(d time.Duration) string {
			for end := at.Add(d); at.Before(end); {
				at = at.Add(50 * time.Millisecond)
				if done, yes := p.settled(at); done {
					return say(yes)
				}
			}
			return ""
		}
		for len(in) > 0 {
			i := strings.IndexAny(in, "|_")
			if i < 0 {
				i = len(in)
			}
			if done, yes := p.feed([]byte(in[:i]), at); done {
				return say(yes)
			}
			if i < len(in) {
				if a := wait(map[byte]time.Duration{'|': 100 * time.Millisecond, '_': time.Second}[in[i]]); a != "" {
					return a
				}
				i++
			}
			in = in[i:]
		}
		return wait(2 * time.Second)
	}
	for in, want := range map[string]string{
		"1": "deny", "n": "deny", "N": "deny", "\x1b": "deny", "\x1bOq": "deny",
		"2": "allow", "y": "allow", "Y": "allow", "\x1bOr": "allow",
		"\x1b[C|\r": "allow", "\x1b[D|\r": "deny", "\t|\r": "deny", "\t|\t|\r": "allow", "\x1bOC|\x1bOM": "allow",
		"\x1b|[C|\r": "allow", "\x1b[|C|\r": "allow", // an arrow key in two pieces
		"\x1b|[C": "", "\x1b[C": "", "\r": "", "\x1b[C\r": "", "y\r": "", "y|\r": "", "yy": "", "y|y|y|y|y": "",
		"y|e|s|\x20|p|l|e|a|s|e": "", "o|k|n": "", "x|y": "", "\x1b[C|x|\r": "", "\x1by": "", "3": "",
		"x_y": "allow", "y|x_n": "deny",
		"\x1b[1;1:3C|\r": "", "\x1b[<35;5;5M|y": "allow", "y|\x1b[<35;5;5M": "allow", "\x1b[M yy": "",
	} {
		if got := run(in, false); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	held := strings.Repeat("y|", 60) // held down from before the keys work
	for _, in := range []string{"y", "n", "\x1b", "1", "2", "\x1b[C|\r", held} {
		if got := run(in, true); got != "" {
			t.Errorf("%q in the first seconds: %q", in, got)
		}
	}
}

// leader-key-encodings 1.4: a terminal gets its own keys back, however the client ends, and the agent's when it attaches.
func TestTheKeyEncodingEndsWithTheClient(t *testing.T) {
	r := newTTYRelay(t, nil)
	r.d.send("\x1b[>5u\x1b[>4;2m\x1b[?1049h\x1b[>1ufull")
	r.waitShown(t, "full")
	r.type_("\x1b[92;5u\x1b[100u")
	if res := <-r.res; !res.Detached {
		t.Fatalf("%+v", res)
	}
	r.waitShown(t, "\x1b[<1u\x1b[>4m\x1b[?1049l\x1b[<1u")

	r = newTTYRelay(t, nil) // the agent left its full screen without undoing what it set there
	r.d.send("\x1b[?1049h\x1b[>1u\x1b[?1049lback")
	r.waitShown(t, "back")
	r.type_(leader + "d")
	<-r.res
	r.waitShown(t, "\x1b[?1049h\x1b[<1u\x1b[?1049l")

	r = newTTYRelay(t, nil)
	r.d.send("\x1b[>5uup")
	r.waitShown(t, "up")
	syscall.Kill(syscall.Getpid(), syscall.SIGHUP)
	<-r.res
	r.waitShown(t, "\x1b[<1u")
}

// clipboard-write 1.3: only after the user did something in the session, and not from behind a popup.
func TestTheClipboardIsSetOnlyAfterTheUser(t *testing.T) {
	r := newTTYRelay(t, nil)
	const set, got = "\x1b]52;c;aGk=\x07", "\x1b]52;c;aGk=\a"
	n := func() int { return strings.Count(r.shown.String(), got) }
	r.d.send(set + "one")
	r.waitShown(t, "one")
	if n() != 0 {
		t.Error("set before the user did anything")
	}
	r.type_("\x1b[?62;22c") // an answer of the terminal, which the agent can cause
	r.d.frame(attach.Data)
	r.d.send(set + "two")
	r.waitShown(t, "two")
	if n() != 0 {
		t.Error("an answer of the terminal counts as the user")
	}
	r.type_("\x1b[<0;5;5m")
	r.d.frame(attach.Data)
	r.d.send(set + "three")
	r.waitShown(t, "three")
	if n() != 1 {
		t.Error("not set after the mouse")
	}
	r.ask("1")
	r.waitShown(t, "keys work in")
	r.d.send(set + "four")
	r.d.conn.SendJSON(attach.Ask, attach.Question{})
	r.waitShown(t, "four")
	if n() != 1 {
		t.Error("set from behind a question")
	}
	time.Sleep(clipAfter)
	r.d.send(set + "five")
	r.waitShown(t, "five")
	if n() != 1 {
		t.Error("set long after the last key")
	}
}

// agent-status 1.3: a title that is set behind a box comes when the box closes, and the terminal has its own back at the end.
func TestTitleBehindABox(t *testing.T) {
	r := newTTYRelay(t, nil)
	const title = "\x1b]2;at work\a"
	r.waitShown(t, "\x1b[22;2t")
	r.ask("1")
	r.waitShown(t, "keys work in")
	r.d.send("\x1b]0;at work\x07behind")
	time.Sleep(100 * time.Millisecond)
	if strings.Contains(r.shown.String(), title) {
		t.Error("the title changes behind the box")
	}
	r.d.conn.SendJSON(attach.Ask, attach.Question{})
	r.waitShown(t, title)
	r.d.conn.SendJSON(attach.Exit, attach.ExitInfo{})
	<-r.res
	r.waitShown(t, "\x1b]2;\a\x1b[23;2t")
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
	r.waitLook(t, "the copy shows the wrong screen", func(l []string) bool { return l[0] == "below" && has(l[28:], "> x") })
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
	s.write([]byte("a\x1b[99999999999999999999b\x1b[99999999999999999999I\x1b[1;1Ha"))
	if r := s.rows(); r == nil || !strings.Contains(r[0], "a") {
		t.Errorf("no copy: %q", r)
	}
}

// request-tools 1.1, 1.2: a definition of a usual size fits a usual terminal, and one from an older session is shown too.
func TestTheBoxOfADefinition(t *testing.T) {
	now := time.Now()
	show := func(q attach.Question, cols, rows int) string {
		p := &popup{q: q, since: now.Add(-time.Minute)}
		return ansi.Strip(strings.Join(p.box(cols, rows, now), "\n"))
	}
	q := attach.Question{Title: "isolait allow tool acli", Keeps: &attach.Group{Scope: "every project", Where: "~/.config/isolait/tools/acli", Lines: []string{
		"+ secret_env = {JIRA_TOKEN = 'pass show work/jira'}", "+ files = ['~/.config/acli/jira_config.yaml', '~/.config/acli/global.yaml']",
		"+ egress_allow = ['example.atlassian.net', 'api.atlassian.com', 'auth.atlassian.com']", "+ refuse = ['auth', 'login', 'config', 'token']"}},
		Ends:  []string{"the agent can use /usr/bin/acli", "runs on this machine: pass show work/jira"},
		Saved: []string{"+ tool_access = {acli = 'ask'}"}, SavedIn: "~/.config/isolait/workspaces/api-0123456789/saved"}
	b := show(q, 80, 24)
	for _, want := range []string{"persistent, every project · ~/.config/isolait/tools/acli", "'auth.atlassian.com'", "'token']", "runs on this machine: pass show work/jira", "[ Allow (y) ]"} {
		if !strings.Contains(b, want) {
			t.Errorf("no %q in\n%s", want, b)
		}
	}
	if b := show(q, 200, 50); !strings.Contains(b, "only with --save · ~/.config/isolait/workspaces/api-0123456789/saved") {
		t.Errorf("%s", b)
	}
	if b := show(attach.Question{Title: "isolait allow port 1", Ends: []string{"x"}}, 80, 24); strings.Contains(b, "persistent") || strings.Contains(b, "--save") {
		t.Errorf("empty groups are shown:\n%s", b)
	}
	if b := show(attach.Question{Title: "isolait allow write x", Lines: []string{"3 files added"}}, 80, 24); !strings.Contains(b, "3 files added") {
		t.Errorf("a question of an older session:\n%s", b)
	}
}

// request-tools 1.2: without room the session is told at once.
func TestAQuestionWithoutRoomIsGivenBack(t *testing.T) {
	r := newTTYRelay(t, nil)
	b := make([]string, 60)
	for i := range b {
		b[i] = "line"
	}
	r.d.conn.SendJSON(attach.Ask, attach.Question{ID: "big", Title: "isolait allow tool x", Ends: b})
	if a := r.answer(t); a.ID != "big" || a.Yes || !a.Unshown {
		t.Errorf("%+v", a)
	}
}
