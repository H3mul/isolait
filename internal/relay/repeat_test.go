package relay

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPiece(t *testing.T) {
	for in, want := range map[string]struct {
		size  int
		r     rune
		times int
	}{
		"─x":                     {3, '─', 0},
		"\u0301x":                {2, 0, 0},
		"\n":                     {1, 0, 0},
		"\xffx":                  {1, 0, 0},
		"\x1b[146bx":             {6, 0, 146},
		"\x1b[b":                 {3, 0, 1},
		"\x1b[0b":                {4, 0, 1},
		"\x1b[99999999999999b":   {17, 0, 999},
		"\x1b[?5bx":              {5, 0, 0},
		"\x1b[1;5bx":             {6, 0, 0},
		"\x1b[31mx":              {5, 0, 0},
		"\x1b(Bx":                {3, 0, 0},
		"\x1b7x":                 {2, 0, 0},
		"\x1b]8;;http://b\ax":    {14, 0, 0},
		"\x1b]8;;http://b\x1b\\": {15, 0, 0},
		"\x1b]8;;":               {5, 0, 0},
		"\x1b":                   {1, 0, 0},
		"\x1b[12":                {4, 0, 0},
	} {
		if size, r, times := piece([]byte(in)); size != want.size || r != want.r || times != want.times {
			t.Errorf("%q: %d %q %d, want %+v", in, size, r, times, want)
		}
	}
	for in, want := range map[string]string{"a─": "a─", "a\xe2\x94": "a", "a\xe2": "a", "\xf0\x9f\x98": "", "a\x94\x94\x94\x94": "a\x94\x94\x94\x94", "a": "a", "": ""} {
		if now, later := whole([]byte(in)); string(now) != want || string(now)+string(later) != in {
			t.Errorf("%q: %q and %q", in, now, later)
		}
	}
}

// leader-command 1.2: the copy repeats the character that was printed last, whatever it is.
func TestTheCopyRepeatsAnyCharacter(t *testing.T) {
	line := strings.Repeat("─", 10)
	for _, out := range [][]string{
		{"tokens\r\n─\x1b[9b"},
		{"tokens\r\n─", "\x1b[9b"},
		{"tokens\r\n\x1b[2m─\x1b[0m", "\x1b[33m\x1b[9b"},
		{"tokens\r\n─\x1b]8;;http://x\a\x1b[9b"},
		{"tokens\r\n─\x1b[4b\x1b[5b"},
	} {
		s := newScreen(10, 2)
		for _, o := range out {
			s.write([]byte(o))
		}
		got := ""
		for _, r := range s.rows()[1] {
			if r == '─' || r == 's' {
				got += string(r)
			}
		}
		if got != line {
			t.Errorf("%q: %q", out, s.rows())
		}
		s.close()
	}
}

// A screen full of repetitions, which the agent can send at any time, takes little memory.
func TestRepetitionsTakeNoMemory(t *testing.T) {
	s := newScreen(10, 2)
	defer s.close()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	s.write([]byte("─" + strings.Repeat("\x1b[999b", 2000)))
	s.rows()
	runtime.ReadMemStats(&after)
	if n := after.Sys - before.Sys; n > 4<<20 {
		t.Errorf("%d bytes more", n)
	}
}

// leader-command 1.1: the prompt opens and closes within a line that the agent draws, or within a character of it.
func TestAnOverlayWithinALine(t *testing.T) {
	line := strings.Repeat("─", 100)
	for name, start := range map[string]string{"normal": "\x1b[H", "alternate": "\x1b[?1049h\x1b[H"} {
		for _, cut := range [][2]string{{"─", "\x1b[99b"}, {"\xe2\x94", "\x80\x1b[99b"}, {"─\x1b[50b", "\x1b[33m\x1b[49b"}, {"─\x1b[99b", ""}} {
			r := newTTYRelay(t, nil)
			r.d.send(start + "tokens\r\n" + cut[0])
			r.waitLook(t, "no agent", func(l []string) bool { return l[0] == "tokens" })
			time.Sleep(30 * time.Millisecond)
			r.type_(leader + ":x")
			r.waitLook(t, "no prompt", func(l []string) bool { return has(l[26:], "x") })
			r.d.send(cut[1])
			time.Sleep(30 * time.Millisecond)
			r.type_("\x1b")
			n := strings.Count(r.shown.String(), "x")
			r.waitLook(t, name+": the line is not whole", func(l []string) bool { return l[1] == line && n > 0 && !has(l[26:], "x") })
		}
	}
}
