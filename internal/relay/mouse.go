package relay

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/H3mul/isolait/internal/term"
	"github.com/charmbracelet/x/ansi"
)

// The mouse, for all boxes at once: a piece of a box that can be clicked is marked with the keys that it stands for. What puts
// a box on the terminal finds the marks (take) and turns clicks into these keys (keys). A box knows nothing of a mouse, so
// every rule about its keys holds for clicks too.

const (
	mouseOn = term.MouseReset + "\x1b[?1000h\x1b[?1006h" // some terminals keep each mode apart
	wheelUp = "\x1b[A"
	wheelDn = "\x1b[B"
)

// button makes text, which stays in one row, something to click on: a click is the same as typing keys. The mark is a
// control sequence without width; plain takes such sequences out of everything that is not isolait's.
func button(text, keys string) string {
	mark := make([]string, len(keys))
	for i := range len(keys) {
		mark[i] = strconv.Itoa(int(keys[i]))
	}
	return "\x1b[" + strings.Join(mark, ";") + "z" + text + "\x1b[z"
}

// place is where a button stands: up rows above the last one, from a column up to another, counted from 1.
type place struct {
	up, from, to int
	text, keys   string
}

// mouse is the state for one box on the screen.
type mouse struct {
	places []place
	down   *place // the button on which the left button was pressed
}

var markRe = regexp.MustCompile(`\x1b\[([0-9;]*)z`)

// take removes the marks from the lines of a box, which is drawn at the bottom of the terminal, and notes the places.
func (m *mouse) take(lines []string) []string {
	m.places = nil
	out := make([]string, len(lines))
	for i, l := range lines {
		var open *place
		end := func() {
			if open != nil {
				open.to = ansi.StringWidth(out[i]) + 1
				open.text = ansi.Cut(ansi.Strip(out[i]), open.from-1, open.to-1)
				m.places = append(m.places, *open)
			}
			open = nil
		}
		at := 0
		for _, x := range markRe.FindAllStringSubmatchIndex(l, -1) {
			out[i] += l[at:x[0]]
			at = x[1]
			end()
			if x[2] < x[3] {
				open = &place{up: len(lines) - 1 - i, from: ansi.StringWidth(out[i]) + 1}
				for _, k := range strings.Split(l[x[2]:x[3]], ";") {
					n, _ := strconv.Atoi(k)
					open.keys += string([]byte{byte(n)})
				}
			}
		}
		out[i] += l[at:]
		end()
	}
	return out
}

func (m *mouse) at(col, up int) *place {
	for i, p := range m.places {
		if p.up == up && col >= p.from && col < p.to {
			return &m.places[i]
		}
	}
	return nil
}

// one event of the mouse in each form: with the pointer as text, in three bytes, and in the form of urxvt
var mouseRe = regexp.MustCompile(`(?s)\x1b\[(?:<(\d{1,5});(\d{1,5});(\d{1,5})([Mm])|<[0-9;]*[Mm]|M.{0,3}|\d[0-9;]*M)`)

// keys gives feed what was read, one piece at a time, until it says that it is done: a click as the keys of its button, the
// wheel as arrow keys when the box has a use for them, and nothing for everything else that the mouse does. feed has to call
// take when the box changed, or the next click would mean what stood there before.
func (m *mouse) keys(b []byte, rows int, wheel bool, feed func([]byte) (done bool)) {
	done := false
	typed := func(b []byte) {
		if len(b) > 0 && !done {
			done = feed(b)
		}
	}
	for len(b) > 0 && !done {
		x := mouseRe.FindSubmatchIndex(b)
		if x == nil {
			break
		}
		typed(b[:x[0]])
		if x[2] >= 0 {
			n := func(i int) int { v, _ := strconv.Atoi(string(b[x[i]:x[i+1]])); return v }
			btn, press := n(2), b[x[8]] == 'M'
			here := m.at(n(4), rows-n(6))
			switch {
			case press && wheel && btn&^28 == 64: // with Shift and the like too
				typed([]byte(wheelUp))
			case press && wheel && btn&^28 == 65:
				typed([]byte(wheelDn))
			case press && btn&32 != 0: // it moves
			case press:
				if m.down = nil; btn == 0 {
					m.down = here
				}
			case btn == 0:
				d := m.down
				m.down = nil
				if d != nil && here != nil && d.text == here.text && d.keys == here.keys {
					typed([]byte(d.keys))
				}
			}
		}
		b = b[x[1]:]
	}
	typed(b)
}
