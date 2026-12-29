package relay

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
	"golang.org/x/sys/unix"
)

const minRows = 7 // lower, a box has no room for a list

var errSmall = errors.New("this terminal is too small for the list")

// noTick is for screens that change only when something is typed.
func noTick(time.Time) (bool, error) { return false, nil }

// notice is a text that stays until the user presses a key.
type notice struct {
	head  string
	lines []string
	since time.Time
	top   int // the first line that is shown
	most  int // the last top that makes sense
}

// noticeGuard is how long a notice ignores keys, and a list Enter: they were typed before it appeared.
const noticeGuard = 500 * time.Millisecond

func (n *notice) box(cols, rows int) []string {
	if cols < minCols || rows < minRows {
		return nil
	}
	inner := innerCols(cols)
	var all []string
	for _, l := range n.lines {
		all = append(all, strings.Split(ansi.Wrap(plain(l), inner, ""), "\n")...)
	}
	room := rows - 4 // the frame, an empty line and the hint
	hint := button("Enter continues", "\r") + " · " + button("Ctrl-C starts nothing", "\x03")
	n.most = max(len(all)-room, 0)
	n.top = min(n.top, n.most)
	if n.most > 0 {
		hint = fmt.Sprintf("↑/↓: %d–%d of %d lines · ", n.top+1, n.top+room, len(all)) + hint
	}
	all = all[n.top:min(n.top+room, len(all))]
	return boxLines(n.head, strings.Join(all, "\n")+"\n\n"+dimStyle.Render(ansi.Truncate(hint, inner, "…")), cols)
}

func (n *notice) feed(b []byte, now time.Time) (done bool) {
	for len(b) > 0 {
		k, size := nextKey(b)
		b = b[size:]
		switch {
		case k == keyNone || k == keyPart:
		case k == keyUp:
			n.top = max(n.top-1, 0)
		case k == keyDown:
			n.top = min(n.top+1, n.most)
		case now.Sub(n.since) >= noticeGuard:
			return true
		}
	}
	return false
}

// ShowHere shows lines in a box until the user presses a key. Ctrl-C gives ErrNoAnswer.
func ShowHere(tty *os.File, head string, lines []string) error {
	unix.IoctlSetInt(int(tty.Fd()), unix.TCFLSH, unix.TCIFLUSH) // what was typed before it appeared
	n := &notice{head: head, lines: lines, since: time.Now()}
	return onScreen(tty, func(cols, rows int) ([]string, error) {
		b := n.box(cols, rows)
		if b == nil {
			return nil, errSmall
		}
		return b, nil
	}, true, n.feed, noTick)
}

// Row is a row of a list. One that is Off is shown and cannot be chosen.
type Row struct {
	Cells []string
	Off   bool
}

// list lets the user choose a row: the arrow keys move, and what is typed filters.
type list struct {
	head   string
	names  []string // of the columns
	rows   []Row
	filter string
	since  time.Time
	at     int // of the rows that match
	chosen int // of all rows; -1: none
	quit   bool
}

func (l *list) match() (out []int) {
	for i, r := range l.rows {
		if strings.Contains(strings.ToLower(strings.Join(r.Cells, " ")), strings.ToLower(l.filter)) {
			out = append(out, i)
		}
	}
	return out
}

func (l *list) box(cols, rows int) []string {
	if cols < minCols || rows < minRows {
		return nil
	}
	inner := innerCols(cols)
	width := make([]int, len(l.names))
	for _, r := range append([]Row{{Cells: l.names}}, l.rows...) {
		for i, c := range r.Cells {
			width[i] = max(width[i], ansi.StringWidth(plain(c)))
		}
	}
	all := 2 * len(width) // the mark in front, and between the columns
	for _, w := range width {
		all += w
	}
	if all > inner {
		for i, w := range width {
			width[i] = min(w, 32)
		}
	}
	line := func(cells []string) string {
		s := ""
		for i, c := range cells {
			c = plain(c)
			if i < len(cells)-1 {
				if over := ansi.StringWidth(c) - width[i]; over > 0 { // the end of a path says more than its start
					c = ansi.TruncateLeft(c, over+1, "…")
				}
				c += strings.Repeat(" ", max(width[i]-ansi.StringWidth(c), 0)+2)
			}
			s += c
		}
		return ansi.Truncate(s, inner-2, "…")
	}
	room := rows - 5 // the frame, the names, an empty line and the hint
	match := l.match()
	l.at = max(min(l.at, len(match)-1), 0)
	from := max(min(l.at-room/2, len(match)-room), 0)
	text := dimStyle.Render("  " + line(l.names))
	for i := from; i < min(from+room, len(match)); i++ {
		r := l.rows[match[i]]
		s := line(r.Cells)
		switch {
		case i == l.at:
			s = barStyle.Render("> " + s)
		case r.Off:
			s = dimStyle.Render("  " + s)
		default:
			s = "  " + s
		}
		keys := strings.Repeat(wheelUp, max(l.at-i, 0)) + strings.Repeat(wheelDn, max(i-l.at, 0))
		if i == l.at {
			keys = "\r"
		}
		text += "\n" + button(s, keys)
	}
	if len(match) == 0 {
		text += "\n  nothing matches"
	}
	hint := "↑/↓ and " + button("Enter", "\r") + " · type to filter · " + button("Esc", "\x1b")
	if l.filter != "" {
		hint = "filter: " + l.filter + " · " + button("Esc clears it", "\x1b")
	}
	if len(match) > room {
		hint = fmt.Sprintf("%d of %d · ", l.at+1, len(match)) + hint
	}
	return boxLines(l.head, text+"\n\n"+dimStyle.Render(ansi.Truncate(hint, inner, "…")), cols)
}

func (l *list) feed(b []byte, now time.Time) (done bool) {
	for len(b) > 0 {
		k, size := nextKey(b)
		switch {
		case k == keyUp:
			l.at = max(l.at-1, 0)
		case k == keyDown:
			l.at++ // box keeps it within the list
		case k == keyEscape && l.filter != "":
			l.filter, l.at = "", 0
		case k == keyEscape:
			l.quit = true
			return true
		case k == keyEnter && now.Sub(l.since) < noticeGuard:
		case k == keyEnter:
			if m := l.match(); l.at < len(m) && !l.rows[m[l.at]].Off {
				l.chosen = m[l.at]
				return true
			}
		case b[0] == 0x7f || b[0] == 0x08:
			if _, n := utf8.DecodeLastRuneInString(l.filter); n > 0 {
				l.filter, l.at = l.filter[:len(l.filter)-n], 0
			}
		case b[0] != 0x1b:
			_, size = utf8.DecodeRune(b)
			if s := plain(string(b[:size])); utf8.ValidString(s) && len(l.filter) < 100 {
				l.filter, l.at = l.filter+s, 0
			}
		}
		b = b[size:]
	}
	return false
}

// PickHere lets the user choose one of rows and returns its index. Escape and Ctrl-C give ErrNoAnswer.
func PickHere(tty *os.File, head string, names []string, rows []Row) (int, error) {
	unix.IoctlSetInt(int(tty.Fd()), unix.TCFLSH, unix.TCIFLUSH) // what was typed before it appeared
	l := &list{head: head, names: names, rows: rows, chosen: -1, since: time.Now()}
	err := onScreen(tty, func(cols, rows int) ([]string, error) {
		b := l.box(cols, rows)
		if b == nil {
			return nil, errSmall
		}
		return b, nil
	}, true, l.feed, noTick)
	if err == nil && l.quit {
		err = ErrNoAnswer
	}
	return l.chosen, err
}
