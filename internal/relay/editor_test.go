package relay

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/pty"
	"github.com/charmbracelet/x/ansi"
)

func TestEditor(t *testing.T) {
	tests := []struct {
		name    string
		chunks  []string
		wantAct action
		want    string
	}{
		{"typing", []string{"mount ~/x"}, actNone, "mount ~/x"},
		{"enter runs", []string{"status\r"}, actRun, "status"},
		{"newline runs too", []string{"status\n"}, actRun, "status"},
		{"enter on an empty line dismisses", []string{"\r"}, actDismiss, ""},
		{"backspace", []string{"abc\x7f\x7fd"}, actNone, "ad"},
		{"backspace on an empty line", []string{"\x7f\x08x"}, actNone, "x"},
		{"ctrl-u clears the line", []string{"abc\x15de"}, actNone, "de"},
		{"escape dismisses", []string{"abc\x1b"}, actDismiss, "abc"},
		{"ctrl-c dismisses", []string{"abc\x03"}, actDismiss, "abc"},
		{"arrow keys move", []string{"ac\x1b[Db\x1b[Cd\x1bOD\x1bOCe"}, actNone, "abcde"},
		{"home and end", []string{"b\x1b[Ha\x1b[Fc"}, actNone, "abc"},
		{"up and down without a list", []string{"a\x1b[A\x1b[Bb"}, actNone, "ab"},
		{"alt keys are ignored", []string{"a\x1bxb"}, actNone, "ab"},
		{"the clipboard is not read", []string{"a\x16b"}, actNone, "ab"},
		{"other control characters are ignored", []string{"ab\x02\x05\x07\t"}, actNone, "ab"},
		{"the mouse is ignored", []string{"a\x1b[<0;3;4Mb"}, actNone, "ab"},
		{"marks that turn the text are ignored", []string{"a\u202eb"}, actNone, "ab"},
		{"utf-8 text and backspace by character", []string{"é☃日\x7f"}, actNone, "é☃"},
		{"a rune split across reads", []string{"\xe2\x98", "\x83x"}, actNone, "☃x"},
		{"input after enter is not applied", []string{"ls\rmore"}, actRun, "ls"},
		{"a long line is capped", []string{strings.Repeat("a", maxLine+50)}, actNone, strings.Repeat("a", maxLine)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEditor()
			var act action
			for _, c := range tc.chunks {
				act, _ = e.feed([]byte(c))
			}
			if act != tc.wantAct || e.text() != tc.want {
				t.Errorf("got action %v text %q, want %v %q", act, e.text(), tc.wantAct, tc.want)
			}
		})
	}
	e := newEditor()
	for in, want := range map[string]bool{"ab": true, "\x1b[A": false, "\x1b[D": true, "\x7f": true} {
		e.in.SetValue("xy")
		e.in.CursorEnd()
		if _, ch := e.feed([]byte(in)); ch != want {
			t.Errorf("%q changes what is visible: %v", in, ch)
		}
	}
	// with the paste key of the library, this command would run a program that reads the clipboard
	if _, cmd := e.in.Update(tea.KeyPressMsg{Code: 'v', Mod: tea.ModCtrl}); cmd != nil && cmd() != nil {
		t.Error("ctrl-v does something")
	}
}

func words(head string, w ...string) (out []Suggestion) {
	for _, x := range w {
		out = append(out, Suggestion{Line: head + x, Word: x, About: "what " + x + " is"})
	}
	return out
}

// leader-command 3.4: which are listed, where, and which one is marked.
func TestTheListOfSuggestions(t *testing.T) {
	show := func(e *editor, cols, rows int) string {
		b, column, up := promptLines(e, cols, rows)
		if len(b) > rows || len(b) > 2 && up != 1 {
			t.Errorf("%dx%d: %d rows, cursor %d above the last", cols, rows, len(b), up)
		}
		for _, l := range b {
			if ansi.StringWidth(l) > cols {
				t.Errorf("%dx%d: too wide: %q", cols, rows, ansi.Strip(l))
			}
		}
		in := ansi.Strip(b[len(b)-1-up])
		if n := len(e.text()); e.atEnd() && !strings.HasSuffix(ansi.Cut(in, 0, column-1), e.text()[max(n-9, 0):]) {
			t.Errorf("%dx%d: the cursor is in column %d of %q", cols, rows, column, in)
		}
		return ansi.Strip(strings.Join(b, "\n"))
	}
	e := newEditor()
	e.feed([]byte("run a"))
	e.offer(words("run ", "a1", "b", "a2", "a3", "a4", "a5", "a6", "a7", "a8"))
	b := show(&e, 80, 24)
	if !strings.Contains(b, "  a5  what a5 is") || !strings.Contains(b, "▸ a1  what a1 is") || strings.Contains(b, "a6") || strings.Contains(b, " b ") || !strings.Contains(b, "1 of 8") || !strings.Contains(b, "> run a1") {
		t.Errorf("\n%s", b)
	}
	if strings.Index(b, "a5") > strings.Index(b, "a1") {
		t.Errorf("the first is not next to the line:\n%s", b)
	}
	e.feed([]byte(strings.Repeat("\x1b[A", 6)))
	if b = show(&e, 80, 24); !strings.Contains(b, "▸ a7") || !strings.Contains(b, "7 of 8") || strings.Contains(b, "a3") || !strings.Contains(b, "> run a7") {
		t.Errorf("after 6 up:\n%s", b)
	}
	e.feed([]byte("\x1b[A\x1b[A"))
	if b = show(&e, 80, 24); !strings.Contains(b, "▸ a1") {
		t.Errorf("past the last:\n%s", b)
	}
	e.feed([]byte("\x1b[B"))
	if b = show(&e, 80, 24); !strings.Contains(b, "▸ a8") {
		t.Errorf("past the first:\n%s", b)
	}
	if act, _ := e.feed([]byte("\r")); act != actRun || e.text() != "run a" {
		t.Errorf("Enter gives %q", e.text())
	}
	for _, size := range [][2]int{{80, 8}, {40, 6}, {40, 3}} {
		if b = show(&e, size[0], size[1]); strings.Contains(b, "▸") || !strings.Contains(b, "> run a8") {
			t.Errorf("%v:\n%s", size, b)
		}
	}
	for _, size := range [][2]int{{30, 24}, {40, 2}} {
		if b = show(&e, size[0], size[1]); b != "> run a8" {
			t.Errorf("%v: %q", size, b)
		}
	}
	e.feed([]byte("\x1b[D"))
	if b = show(&e, 80, 24); strings.Contains(b, "a8") {
		t.Errorf("with the cursor within the line:\n%s", b)
	}
	if e.feed([]byte("\t")); e.text() != "run a" {
		t.Errorf("Tab within the line gives %q", e.text())
	}
	e.feed([]byte("\x1b[C\x1b[B\t"))
	if e.text() != "run a8" {
		t.Errorf("Tab gives %q", e.text())
	}

	e = newEditor()
	e.feed([]byte("mount ~/d"))
	e.offer(words("mount ", "~/Documents"))
	if b = show(&e, 80, 24); strings.Contains(b, "▸") || !strings.Contains(b, "> mount ~/documents") {
		t.Errorf("a single one:\n%s", b)
	}
	if e.feed([]byte("\t")); e.text() != "mount ~/Documents" {
		t.Errorf("Tab gives %q", e.text())
	}
	long := strings.Repeat("0123456789", 12)
	e.feed([]byte(long))
	e.offer(words(e.text(), "next"))
	if b = show(&e, 60, 24); !strings.Contains(b, "456789") {
		t.Errorf("a long line does not show its end:\n%s", b)
	}
	e.offer(words("mount ", "~/Documents"+long+"\x1b[2J", "~/Documents"+long+"\u202e"))
	if e.offered != nil {
		t.Error("offered with a control character")
	}
	e.offer([]Suggestion{{Line: e.text() + "1", Word: "1\x1b[2J", About: "\u202e"}, {Line: e.text() + "2", Word: "2", About: "\x1b[2J"}})
	raw, _, _ := promptLines(&e, 80, 24)
	if s := strings.Join(raw, ""); strings.Contains(s, "\x1b[2J") || strings.Contains(s, "\u202e") {
		t.Errorf("%q", s)
	}
}

// leader-command 2.1, 3.3: on the terminal: the line stays in its row, and what the list uncovers comes back.
func TestSuggestionsOnTheTerminal(t *testing.T) {
	r := newTTYRelay(t, nil)
	f := func(line string) []Suggestion { return words("", "stop", "status", "start") }
	r.offers.Store(&f)
	r.d.send("\x1b[?1049h" + fill())
	r.waitLook(t, "no agent", func(l []string) bool { return l[29] == "agent row 30 日本" })
	r.type_(leader + ":st")
	r.waitLook(t, "no list", func(l []string) bool {
		return has(l[28:29], "> stop") && has(l[26:27], "▸ stop") && has(l[25:26], "status") && has(l[24:25], "start") && l[22] == "agent row 23 日本"
	})
	r.type_("a")
	r.waitLook(t, "the list did not shrink", func(l []string) bool {
		return has(l[28:29], "> status") && l[23] == "agent row 24 日本" && !has(l, "stop")
	})
	r.type_("\x1b[A\t")
	r.waitLook(t, "Tab did not take the second", func(l []string) bool { return has(l[28:29], "> start ") && l[26] == "agent row 27 日本" })
	pty.SetSize(r.master, 60, 20)
	r.winch <- nil
	r.waitShown(t, "\x1b[19;10H") // the cursor after a resize
	r.type_("\r")
	if got := r.call(t); got != "start" {
		t.Errorf("ran %q", got)
	}
}

// leader-command 3.3: a search that never ends keeps nobody waiting, and an answer for another line is not used.
func TestSlowSuggestions(t *testing.T) {
	r := newTTYRelay(t, nil)
	stuck := make(chan struct{})
	var asked atomic.Int32
	f := func(line string) []Suggestion {
		if asked.Add(1); line == "s" {
			<-stuck
			return words("", "sWRONG")
		}
		return words("", line+"-right")
	}
	r.offers.Store(&f)
	r.type_(leader + ":s")
	eventually(t, "a search", func() bool { return asked.Load() == 1 })
	r.type_("t")
	r.waitLook(t, "typing waits", func(l []string) bool { return has(l, "> st") })
	r.type_("\x1b")
	r.waitShown(t, "\x1b[?1049l")
	r.type_(leader + ":ab")
	r.waitLook(t, "no second prompt", func(l []string) bool { return has(l, "> ab") })
	if n := asked.Load(); n != 1 {
		t.Errorf("%d searches at a time", n)
	}
	close(stuck)
	r.waitLook(t, "no search for the line of now", func(l []string) bool { return has(l, "> ab-right") })
	r.type_("\r")
	if got := r.call(t); got != "ab" {
		t.Errorf("ran %q", got)
	}
	time.Sleep(10 * time.Millisecond)
	if strings.Contains(r.shown.String(), "WRONG") {
		t.Error("an answer for another line is shown")
	}
}

// leader-command 2.1: on terminals of any size, on both screens, the prompt works and leaves the agent's rows as they were.
func TestThePromptOnSmallTerminals(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {40, 10}, {40, 3}, {30, 2}} {
		for _, start := range []string{"\x1b[H", "\x1b[?1049h\x1b[H"} {
			cols, rows := size[0], size[1]
			r := newTTYRelay(t, nil)
			pty.SetSize(r.master, cols, rows)
			r.winch <- nil
			if f := r.d.frame(attach.Resize); f.Type != attach.Resize {
				t.Fatal("no resize")
			}
			r.d.send(start)
			for i := 1; i <= rows; i++ {
				r.d.send(fmt.Sprintf("\x1b[%d;1Hrow %d", i, i))
			}
			see := func(what string, ok func(l []string) bool) {
				t.Helper()
				for i := 0; !ok(r.look(cols, rows)); i++ {
					if i > 200 {
						t.Fatalf("%dx%d: %s:\n%s", cols, rows, what, strings.Join(r.look(cols, rows), "\n"))
					}
					time.Sleep(20 * time.Millisecond)
				}
			}
			all := func(l []string) bool { return l[0] == "row 1" && l[rows-1] == fmt.Sprintf("row %d", rows) }
			see("no agent", all)
			r.type_(leader + ":stat")
			see("no prompt", func(l []string) bool { return has(l, "> stat") && has(l, "isolait command") == (rows > 2) })
			r.type_("us\r")
			if got := r.call(t); got != "status" {
				t.Errorf("ran %q", got)
			}
			see("the rows did not come back", all)
		}
	}
}

// leader-command 3.5: up on an empty line goes back through the past commands; a changed one is a line like any other.
func TestPastCommands(t *testing.T) {
	const up, down = "\x1b[A", "\x1b[B"
	for keys, want := range map[string]string{
		up: "status", up + up: "list", up + up + up + up: "allow port 1", up + up + down: "status", up + down: "", down: "", up + down + up: "status",
		"  " + up: "status", "st" + up: "st", up + "x": "statusx", up + "\x7f" + up: "statu", up + "\x15" + up: "status", up + "\x1b[D" + up: "list",
		up + up + "\x1bOB": "status", up + "\t": "status", up + "\x10": "list", up + up + "\x0e": "status", up + "\x1b[200~ x\x1b[201~" + up: "status x",
	} {
		e := newEditor("allow port 1", "list", "bad\x1b[2J", "status")
		e.feed([]byte(keys))
		if e.text() != want {
			t.Errorf("%q: %q, want %q", keys, e.text(), want)
		}
	}
	e := newEditor()
	if _, changed := e.feed([]byte(up)); changed || e.text() != "" {
		t.Error("something without a history")
	}
	e = newEditor("st")
	e.feed([]byte(up))
	e.offer(words("", "stop", "status"))
	if b, _, _ := promptLines(&e, 80, 24); len(b) != 3 {
		t.Errorf("a list over a past command: %q", b)
	}
	e.feed([]byte("o"))
	if e.feed([]byte("\t")); e.text() != "stop" {
		t.Errorf("no suggestions after a change: %q", e.text())
	}
	e = newEditor("status")
	if act, _ := e.feed([]byte(up + "\r")); act != actRun || e.text() != "status" {
		t.Errorf("Enter gives %q", e.text())
	}
}
