package relay

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"charm.land/lipgloss/v2"
	"github.com/H3mul/isolait/internal/attach"
	"github.com/charmbracelet/x/ansi"
)

// The look of everything isolait draws over a session.
var (
	boxStyle  = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Yellow).Padding(0, 1)
	boldStyle = lipgloss.NewStyle().Bold(true)
	dimStyle  = lipgloss.NewStyle().Faint(true)
	barStyle  = lipgloss.NewStyle().Reverse(true)
)

const minCols = 34 // narrower, the two answers do not fit

// The headings of the boxes.
const (
	headAsk     = "isolait permission request"
	headCommand = "isolait command"
)

// innerCols is the room for text in a box, which is as wide as the terminal.
func innerCols(cols int) int { return max(cols-4, 1) }

// boxLines frames text, which may be styled, for a terminal of cols columns, with head in the upper border.
func boxLines(head, text string, cols int) []string {
	head = plain(head)
	b := strings.Split(boxStyle.Width(cols).Render(text), "\n")
	edge := lipgloss.NewStyle().Foreground(lipgloss.Yellow)
	head = ansi.Truncate(head, cols-6, "…")
	b[0] = edge.Render("╭─ ") + boldStyle.Render(head) + edge.Render(" "+strings.Repeat("─", cols-5-ansi.StringWidth(head))+"╮")
	return b
}

// plain makes text safe to draw: no control characters and no invisible marks, some of which turn the text around.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// popup is a question on the screen. It ignores every key until guard has passed since it appeared. Then one key answers,
// if nothing else is typed for a moment before and after it, or the user picks an answer with the arrow keys and confirms
// it with Enter; at first none is picked.
type popup struct {
	q     attach.Question
	since time.Time
	guard time.Duration
	own   *FollowUp // it is not one of the daemon

	pick   pick
	picked time.Time // when
	alone  bool      // one key picked it: it is the answer when nothing follows
	last   time.Time // the last key of any kind
	tail   []byte    // the start of a sequence, in case the rest comes late
}

type pick int

const (
	undecided pick = iota
	deny
	allow
)

const (
	aloneFor   = 500 * time.Millisecond // before and after a key that answers by itself
	enterAfter = 50 * time.Millisecond  // sooner than this after the arrow key, Enter is part of a paste
)

// feed applies the keyboard bytes that were read at now. Several calls with the same now are one read.
func (p *popup) feed(b []byte, now time.Time) (answered, yes bool) {
	if len(p.tail) > 0 && len(b) > 0 && now.Sub(p.last) < aloneFor && (len(p.tail) > 1 || b[0] == '[' || b[0] == 'O') {
		b = append(p.tail, b...) // an arrow key in two pieces is no Escape
		p.last = time.Time{}
	}
	p.tail = nil
	for len(b) > 0 {
		k, n := nextKey(b)
		if k == keyPart || k == keyEscape {
			p.tail = append([]byte(nil), b[:n]...)
		}
		b = b[n:]
		if k == keyNone {
			continue
		}
		before := p.last
		p.last = now
		if now.Sub(p.since) < p.guard {
			continue
		}
		was, at, single := p.pick, p.picked, p.alone
		p.pick, p.picked, p.alone = undecided, now, false
		switch k {
		case keyLeft:
			p.pick = deny
		case keyRight:
			p.pick = allow
		case keyTab:
			if p.pick = deny; was == deny {
				p.pick = allow
			}
		case keyEnter:
			if was != undecided && !single && now.Sub(at) >= enterAfter {
				return true, was == allow
			}
		case keyDeny, keyEscape, keyAllow:
			if now.Sub(before) >= aloneFor {
				p.alone, p.pick = true, deny
				if k == keyAllow {
					p.pick = allow
				}
			}
		}
	}
	return false, false
}

// settled says whether a key that answers by itself has stood alone for long enough.
func (p *popup) settled(now time.Time) (answered, yes bool) {
	return p.alone && now.Sub(p.picked) >= aloneFor, p.pick == allow
}

type key int

const (
	keyOther key = iota
	keyNone      // nothing that was typed: the mouse, a key that is released, a report of the terminal
	keyPart      // the start of a sequence
	keyLeft
	keyRight
	keyUp
	keyDown
	keyTab
	keyEnter
	keyEscape
	keyDeny
	keyAllow
)

// nextKey reads one key from b, which the input filter has turned into what a plain terminal sends, and says how many
// bytes it takes.
func nextKey(b []byte) (key, int) {
	switch b[0] {
	case '\r', '\n':
		return keyEnter, 1
	case '\t':
		return keyTab, 1
	case '1', 'n', 'N':
		return keyDeny, 1
	case '2', 'y', 'Y':
		return keyAllow, 1
	case 0x1b:
	default:
		return keyOther, 1
	}
	switch {
	case len(b) == 1:
		return keyEscape, 1
	case b[1] == 'O' && len(b) > 2: // arrows in application mode, and the keypad
		switch b[2] {
		case 'M':
			return keyEnter, 3
		case 'q':
			return keyDeny, 3
		case 'r':
			return keyAllow, 3
		}
		return arrow(b[2]), 3
	case b[1] == 'O' || b[1] == '[' && len(b) == 2:
		return keyPart, 2
	case b[1] != '[': // Alt with a key
		return keyOther, 2
	}
	i := 2
	for i < len(b) && (b[i] < 0x40 || b[i] > 0x7e) {
		i++
	}
	if i == len(b) {
		return keyPart, i
	}
	params, final := string(b[2:i]), b[i]
	_, mods, _ := strings.Cut(params, ";")
	switch {
	case strings.HasSuffix(mods, ":3"), strings.HasPrefix(params, "<"), strings.HasPrefix(params, "?"), final == 'I', final == 'O', final == 'R':
		return keyNone, i + 1
	case final == 'M' && params == "": // the mouse in its old form: three bytes follow
		return keyNone, min(i+4, len(b))
	}
	return arrow(final), i + 1
}

func arrow(b byte) key {
	switch b {
	case 'D':
		return keyLeft
	case 'C':
		return keyRight
	case 'A':
		return keyUp
	case 'B':
		return keyDown
	}
	return keyOther
}

// box draws the question. It is nil when the terminal is too small for what a yes does and the two answers. The settings
// that only --save would write are left out first, then the hint.
func (p *popup) box(cols, rows int, now time.Time) []string {
	if cols < minCols {
		return nil
	}
	denyB, allowB := "[ Deny (n) ]", "[ Allow (y) ]"
	hint := "Esc denies · ←/→ and Enter work too"
	if left := p.guard - now.Sub(p.since); left > 0 {
		denyB, allowB = dimStyle.Render(denyB), dimStyle.Render(allowB)
		hint = fmt.Sprintf("keys work in %d s", (left+time.Second-1)/time.Second)
	}
	switch p.pick {
	case deny:
		denyB = barStyle.Render(denyB)
	case allow:
		allowB = barStyle.Render(allowB)
	}
	if now.Sub(p.since) >= p.guard { // sooner there is nothing to click, so a press then does not count either
		denyB, allowB = button(denyB, "n"), button(allowB, "y")
	}
	head := boldStyle.Render(plain(p.q.Title))
	for _, l := range p.q.Lines {
		head += "\n" + plain(l)
	}
	part := func(name, where string, lines []string) string {
		name = plain(name)
		if len(lines) == 0 {
			return ""
		}
		if where != "" {
			name += " · " + plain(where)
		}
		s := "\n\n" + dimStyle.Render(name)
		for _, l := range lines {
			s += "\n" + plain(l)
		}
		return s
	}
	if g := p.q.Keeps; g != nil {
		head += part(g.Name(), g.Where, g.Lines)
	}
	head += part(p.q.EndsName(), "", p.q.Ends)
	saved := part(attach.HeadSaved, p.q.SavedIn, p.q.Saved)
	answers := "\n\n" + denyB + "  " + allowB
	hint = "\n" + dimStyle.Render(hint)
	for _, text := range []string{head + saved + answers + hint, head + answers + hint, head + answers} {
		if b := boxLines(headAsk, text, cols); len(b) <= rows {
			return b
		}
	}
	return nil
}

// commandLines is the box around text, or one plain row when the terminal has no room for it.
func commandLines(text string, style lipgloss.Style, cols, rows int) []string {
	if cols < minCols || rows < 3 {
		return []string{style.Render(ansi.Truncate(text, max(cols-1, 1), "…"))}
	}
	lines := cutRows(strings.Split(ansi.Wrap(text, innerCols(cols), ""), "\n"), rows-2, cols)
	for i, l := range lines {
		lines[i] = style.Render(l)
	}
	return boxLines(headCommand, strings.Join(lines, "\n"), cols)
}

// cutRows leaves at most room rows, the last one with a mark when some are missing.
func cutRows(lines []string, room, cols int) []string {
	if len(lines) > room {
		lines = lines[:room]
		lines[room-1] = ansi.Truncate(lines[room-1], innerCols(cols)-1, "") + "…"
	}
	return lines
}

// promptLines draws the leader prompt: the suggestions, when there is room for them, and the line that the user types. The
// cursor stands in the given column, counted from 1, of the row that is up rows above the last one.
func promptLines(e *editor, cols, rows int) (lines []string, column, up int) {
	if cols < minCols || rows < 3 {
		row, at := e.row(cols)
		return []string{row}, at + 1, 0
	}
	inner := innerCols(cols)
	row, at := e.row(inner)
	all := append(e.list(inner), row)
	if len(all)+2 > rows {
		all = all[len(all)-1:]
	}
	return boxLines(headCommand, strings.Join(all, "\n"), cols), at + 3, 1
}

// resultLines shows what a command of the leader prompt printed. stay says that it is more than one row, which takes a moment to
// read, and draw makes the box, also for another size.
func resultLines(text string, cols, rows int) (stay bool, draw func(cols, rows int) []string) {
	var lines []string
	for _, l := range strings.Split(strings.ReplaceAll(text, "\t", "    "), "\n") {
		if l = strings.TrimRight(plain(l), " "); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		lines = []string{"done"}
	}
	small := func(cols, rows int) bool { return cols < minCols || rows < 5 } // the frame, the hint and two rows
	stay = !small(cols, rows) && (len(lines) > 1 || ansi.StringWidth(lines[0]) > innerCols(cols))
	draw = func(cols, rows int) []string {
		if small(cols, rows) {
			return commandLines(strings.Join(lines, " | "), lipgloss.NewStyle(), cols, rows)
		}
		if !stay { // no key closes it
			return boxLines(headCommand, strings.Join(resultRows(lines, cols, rows-2), "\n"), cols)
		}
		return boxLines(headCommand, strings.Join(resultRows(lines, cols, rows-3), "\n")+"\n"+
			button(dimStyle.Render(ansi.Truncate("press a key or click here to close", innerCols(cols), "…")), "\r"), cols)
	}
	return stay, draw
}

// resultRows wraps lines into at most room rows. When they need more, whole lines are left out at the end.
func resultRows(lines []string, cols, room int) []string {
	var all []string
	fit := 0 // lines that leave a row for the note
	for i, l := range lines {
		all = append(all, strings.Split(ansi.Wrap(l, innerCols(cols), ""), "\n")...)
		if len(all) < room {
			fit = i + 1
		}
	}
	if len(all) <= room {
		return all
	}
	first := strings.Split(ansi.Wrap(lines[0], innerCols(cols), ""), "\n")
	if fit == 0 {
		all, fit = cutRows(first, room-1, cols), 1
	} else {
		all = strings.Split(ansi.Wrap(strings.Join(lines[:fit], "\n"), innerCols(cols), ""), "\n")
	}
	note := "… "
	if n := len(lines) - fit; n > 0 {
		note = fmt.Sprintf("… %d ", n)
	}
	return append(all, dimStyle.Render(ansi.Truncate(note+"more; run it in a shell to read all of it", innerCols(cols), "…")))
}
