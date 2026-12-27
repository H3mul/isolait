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

// boxLines frames text, which may be styled, for a terminal of cols columns.
func boxLines(text string, cols int) []string {
	return strings.Split(boxStyle.Width(min(cols, 100)).Render(text), "\n")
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

// popup is a question on the screen. It ignores every key until guard has passed since it appeared. Then the user picks
// an answer and confirms it; at first none is picked.
type popup struct {
	q     attach.Question
	since time.Time
	guard time.Duration
	pick  pick
}

type pick int

const (
	undecided pick = iota
	refuse
	allow
)

// feed applies keyboard bytes: the arrow keys and Tab pick, Enter confirms. Everything else does nothing.
// Enter confirms only what an earlier read picked: a terminal without paste markers hands over a paste in one piece.
func (p *popup) feed(b []byte, now time.Time) (answered, yes bool) {
	if now.Sub(p.since) < p.guard {
		return false, false
	}
	picked := false // in this read
	for len(b) > 0 {
		key, n := nextKey(b)
		b = b[n:]
		picked = picked || key == keyLeft || key == keyRight || key == keyTab
		switch key {
		case keyLeft:
			p.pick = refuse
		case keyRight:
			p.pick = allow
		case keyTab:
			if p.pick == refuse {
				p.pick = allow
			} else {
				p.pick = refuse
			}
		case keyEnter:
			if p.pick != undecided && !picked {
				return true, p.pick == allow
			}
		}
	}
	return false, false
}

type key int

const (
	keyOther key = iota
	keyLeft
	keyRight
	keyTab
	keyEnter
)

// nextKey reads one key from b, also in the forms that a terminal uses when the agent asked for other key codes, and
// says how many bytes it takes. A key that is released is no key.
func nextKey(b []byte) (key, int) {
	switch {
	case b[0] == '\r' || b[0] == '\n':
		return keyEnter, 1
	case b[0] == '\t':
		return keyTab, 1
	case b[0] != 0x1b || len(b) == 1:
		return keyOther, 1
	case b[1] == 'O' && len(b) > 2:
		return arrow(b[2]), 3
	case b[1] != '[':
		return keyOther, 2
	}
	i := 2
	for i < len(b) && (b[i] < 0x40 || b[i] > 0x7e) {
		i++
	}
	if i == len(b) {
		return keyOther, i
	}
	params, final := string(b[2:i]), b[i]
	code, mods, _ := strings.Cut(params, ";")
	switch {
	case strings.HasSuffix(mods, ":3"): // the key was released
		return keyOther, i + 1
	case final == 'u' && code == "13":
		return keyEnter, i + 1
	case final == 'u' && code == "9":
		return keyTab, i + 1
	case final == 'u' || strings.HasPrefix(params, "<"): // another key, or the mouse
		return keyOther, i + 1
	}
	return arrow(final), i + 1
}

func arrow(b byte) key {
	switch b {
	case 'D':
		return keyLeft
	case 'C':
		return keyRight
	}
	return keyOther
}

// box draws the question. It is nil when the terminal is too small for the title and the two answers; the explanation is
// cut first.
func (p *popup) box(cols, rows int, now time.Time) []string {
	if cols < minCols {
		return nil
	}
	refuseB, allowB := "[ Refuse ]", "[ Allow ]"
	hint := "←/→ picks, Enter confirms"
	if left := p.guard - now.Sub(p.since); left > 0 {
		refuseB, allowB = dimStyle.Render(refuseB), dimStyle.Render(allowB)
		hint = fmt.Sprintf("keys work in %d s", (left+time.Second-1)/time.Second)
	}
	switch p.pick {
	case refuse:
		refuseB = barStyle.Render(refuseB)
	case allow:
		allowB = barStyle.Render(allowB)
	}
	title, answers := boldStyle.Render(plain(p.q.Title)), refuseB+"  "+allowB+"  "+dimStyle.Render(hint)
	for n := len(p.q.Lines); n >= 0; n-- {
		text := title
		for _, l := range p.q.Lines[:n] {
			text += "\n" + plain(l)
		}
		if n < len(p.q.Lines) {
			text += "\n" + dimStyle.Render("… make the terminal larger to read all of it")
		}
		if b := boxLines(text+"\n\n"+answers, cols); len(b) <= rows {
			return b
		}
	}
	return nil
}

// barLine is one row in reverse video.
func barLine(text string, cols int) string {
	return barStyle.Render(ansi.Truncate(plain(text), max(cols-1, 1), "…"))
}

// resultLines shows what a command of the leader prompt printed: one line as a bar, more in a box.
func resultLines(text string, cols, rows int) []string {
	var lines []string
	for _, l := range strings.Split(strings.ReplaceAll(text, "\t", "    "), "\n") {
		if l = strings.TrimRight(plain(l), " "); l != "" {
			lines = append(lines, ansi.Truncate(l, max(min(cols, 100)-4, 1), "…"))
		}
	}
	room := rows - 3 // the frame and the hint
	if len(lines) < 2 || cols < minCols || room < 2 {
		return []string{barLine(strings.Join(lines, " | "), cols)}
	}
	if n := len(lines); n > room {
		lines = append(lines[:room-1], dimStyle.Render(fmt.Sprintf("… %d more; run it in a shell to read all of it", n-room+1)))
	}
	return boxLines(strings.Join(lines, "\n")+"\n"+dimStyle.Render("press a key to close"), cols)
}
