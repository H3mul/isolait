package relay

import (
	"strings"
	"time"

	"github.com/charmbracelet/x/vt"
)

const (
	screenWait = time.Second            // how long the output may wait for the copy; then the copy is given up
	rowsWait   = 250 * time.Millisecond // how long an overlay waits for it
	maxRender  = 1 << 20                // a picture larger than this is not one of a screen
)

// screen is a copy of what the agent has drawn, so that an overlay can show it behind itself. It is only a picture: what
// the agent sends is hostile, so the copy is kept in a goroutine of its own, and one that fails or is too slow is given up.
// An overlay then has an empty background, and nothing else changes.
type screen struct {
	do   chan func(*vt.Emulator)
	gone chan struct{} // closed when the goroutine has ended
	dead bool          // guarded by the relay's lock, as every method is
	last rune          // the character that was printed last; 0: none
}

func newScreen(cols, rows int) *screen {
	s := &screen{do: make(chan func(*vt.Emulator), 64), gone: make(chan struct{})}
	go func() {
		defer close(s.gone)
		defer func() { recover() }()
		e := vt.NewEmulator(cols, rows)
		defer e.Close()
		e.SetScrollbackSize(1)
		go func() { // answers to queries of the agent: nobody asked this terminal
			b := make([]byte, 1024)
			for {
				if _, err := e.Read(b); err != nil {
					return
				}
			}
		}()
		for f := range s.do {
			f(e)
		}
	}()
	return s
}

func (s *screen) run(f func(*vt.Emulator)) {
	if s.dead {
		return
	}
	select {
	case s.do <- f:
		return
	default:
	}
	select {
	case s.do <- f:
	case <-s.gone:
		s.close()
	case <-time.After(screenWait):
		s.close()
	}
}

// ponytail: a copy that was given up stays so until the next attach
func (s *screen) close() {
	if !s.dead {
		s.dead = true
		close(s.do)
	}
}

// write takes output that went to the terminal, sequences complete, as the sanitizer gives it.
func (s *screen) write(b []byte) {
	b, last := shortNumbers(b), s.last
	for rest := b; len(rest) > 0; {
		size, r, _ := piece(rest)
		if rest = rest[size:]; r != 0 {
			s.last = r
		}
	}
	s.run(func(e *vt.Emulator) { draw(e, b, last) })
}

// draw writes b with its repetitions resolved: the emulator remembers only a character of ASCII for them. It writes in
// parts, so that a short output that asks for much takes no memory.
func draw(e *vt.Emulator, b []byte, last rune) {
	var out []byte
	for len(b) > 0 {
		size, r, times := piece(b)
		if times == 0 {
			out = append(out, b[:size]...)
		} else if last != 0 {
			out = append(out, strings.Repeat(string(last), times)...)
		}
		if b = b[size:]; r != 0 {
			last = r
		}
		if len(out) > 4096 {
			e.Write(out)
			out = out[:0]
		}
	}
	e.Write(out)
}

func (s *screen) resize(cols, rows int) {
	s.run(func(e *vt.Emulator) { e.Resize(cols, rows) })
}

// rows is the picture, one string with its colours for each row, or nil when there is none.
func (s *screen) rows() []string {
	got := make(chan string, 1)
	s.run(func(e *vt.Emulator) { got <- e.Render() })
	if s.dead {
		return nil
	}
	select {
	case r := <-got:
		if len(r) > maxRender {
			return nil
		}
		return strings.Split(strings.ReplaceAll(r, "\r", ""), "\n")
	case <-s.gone:
	case <-time.After(rowsWait):
	}
	return nil
}

// shortNumbers returns a copy of b in which no number of a control sequence has more than three digits, or four in
// the number of a mode (such as ?1049): the emulator repeats a character as often as it is told, which can be for ever.
func shortNumbers(b []byte) []byte {
	out := make([]byte, 0, len(b))
	in, digits, most := false, 0, 3
	for i, c := range b {
		switch {
		case !in:
			in, digits, most = c == '[' && i > 0 && b[i-1] == 0x1b || c == 0x9b && (i == 0 || b[i-1] < 0x80), 0, 3 // 0x9b also ends some letters
		case c >= '0' && c <= '9':
			if digits++; digits > most {
				continue
			}
		case c >= 0x20 && c < 0x40:
			if digits = 0; c == '?' {
				most = 4
			}
		case c >= 0x40 && c < 0x7f, c == 0x1b, c == 0x18, c == 0x1a: // the end; other bytes may stand inside a number
			in = false
		}
		out = append(out, c)
	}
	return out
}
