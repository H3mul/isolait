package relay

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	bind "charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	uv "github.com/charmbracelet/ultraviolet"
	"github.com/charmbracelet/x/ansi"
)

// action is what the prompt should do after some input.
type action int

const (
	actNone    action = iota // keep editing (a redraw may be needed: see changed)
	actRun                   // Enter on a non-empty line
	actDismiss               // Escape, Ctrl-C, or Enter on an empty line
)

const (
	maxLine = 256 // characters; a command line longer than this is a mistake
	maxShow = 5   // suggestions in the list at a time
)

// Suggestion is a possible word for the end of the line in the prompt.
type Suggestion struct {
	Line  string // the whole line with it
	Word  string // the word, as the list shows it
	About string // what it is
}

// editor is the line of the leader prompt with its suggestions. One of them is chosen: the user sees the rest of it dimmed
// behind the cursor, and Tab takes it. They are shown only while the cursor is at the end of the line.
type editor struct {
	in      textinput.Model
	keys    uv.EventDecoder
	partial []byte // an incomplete UTF-8 sequence cut by a read boundary
	offered []Suggestion
	past    []string // commands that were run, the last one at the end
	at      int      // which of them the line shows; len(past): none, the user types
}

func newEditor(past ...string) editor {
	in := textinput.New()
	in.CharLimit = maxLine
	in.SetVirtualCursor(false) // the terminal's own is used
	in.SetStyles(textinput.Styles{})
	in.ShowSuggestions = true
	in.KeyMap.Paste = bind.NewBinding()                                         // it would read the clipboard of the host
	in.KeyMap.AcceptSuggestion = bind.NewBinding()                              // feed does it
	in.KeyMap.NextSuggestion = bind.NewBinding(bind.WithKeys("up", "ctrl+p"))   // the first one is the lowest in the list
	in.KeyMap.PrevSuggestion = bind.NewBinding(bind.WithKeys("down", "ctrl+n")) //
	in.Focus()
	past = slices.DeleteFunc(slices.Clone(past), func(l string) bool { return plain(l) != l })
	return editor{in: in, past: past, at: len(past)}
}

func (e *editor) text() string { return e.in.Value() }

func (e *editor) atEnd() bool { return e.in.Position() == utf8.RuneCountInString(e.text()) }

// offer sets what is possible for the line; what does not begin like the line is not shown. A line that cannot be shown as
// it is, such as one with a control character in the name of a file, is left out.
func (e *editor) offer(s []Suggestion) {
	e.offered = nil
	for _, x := range s {
		if plain(x.Line) == x.Line {
			e.offered = append(e.offered, x)
		}
	}
	e.refresh()
}

// recalled says whether the line is a past command that was not changed. Up and down then go through those.
func (e *editor) recalled() bool { return e.at < len(e.past) }

// recall shows the past command that is step further, and an empty line after the last one.
func (e *editor) recall(step int) {
	e.at = min(max(e.at+step, 0), len(e.past))
	line := ""
	if e.recalled() {
		line = e.past[e.at]
	}
	e.in.SetValue(line)
	e.in.CursorEnd()
}

func (e *editor) refresh() {
	var lines []string
	if e.atEnd() && !e.recalled() {
		for _, s := range e.offered {
			lines = append(lines, s.Line)
		}
	}
	e.in.SetSuggestions(lines)
}

// feed applies keyboard bytes. It stops at the first Enter or dismissal and reports it; changed says whether something
// that is visible differs from before.
func (e *editor) feed(in []byte) (act action, changed bool) {
	b, partial := whole(append(e.partial, in...))
	e.partial = append([]byte(nil), partial...)
	for len(b) > 0 {
		n, ev := e.keys.Decode(b)
		b = b[max(n, 1):]
		press, ok := ev.(uv.KeyPressEvent)
		if !ok {
			continue // the mouse, an answer of the terminal
		}
		k := tea.KeyPressMsg(tea.Key(uv.Key(press)))
		k.Text = plain(k.Text)
		switch k.String() {
		case "enter", "ctrl+j":
			if e.text() == "" {
				return actDismiss, changed
			}
			return actRun, changed
		case "esc", "ctrl+c":
			return actDismiss, changed
		case "tab":
			if m := e.in.MatchedSuggestions(); len(m) > 0 {
				e.in.SetValue(m[e.in.CurrentSuggestionIndex()])
				e.in.CursorEnd()
				changed = true
			}
		default:
			text, pos, at := e.text(), e.in.Position(), e.in.CurrentSuggestionIndex()
			switch up := bind.Matches(k, e.in.KeyMap.NextSuggestion); {
			case up && (e.recalled() || strings.TrimSpace(text) == ""):
				e.recall(-1)
			case e.recalled() && bind.Matches(k, e.in.KeyMap.PrevSuggestion):
				e.recall(1)
			default:
				e.in, _ = e.in.Update(k)
				if text != e.text() {
					e.at = len(e.past)
				}
			}
			changed = changed || text != e.text() || pos != e.in.Position() || at != e.in.CurrentSuggestionIndex()
		}
		e.refresh()
	}
	return actNone, changed
}

const mark = "> "

// row draws the line in width columns, and says in which one the cursor stands, from 0.
func (e *editor) row(width int) (string, int) {
	in := e.in
	in.Prompt = mark
	in.SetSuggestions(nil) // drawn here: the library takes the wrong part of one when the line scrolls
	in.SetWidth(max(width-len(mark)-1, 1))
	in.SetCursor(in.Position()) // makes the cursor visible in this width
	e.in.SetWidth(in.Width())
	text, at := in.View(), in.Cursor().Position.X
	if m := e.in.MatchedSuggestions(); len(m) > 0 {
		if rest := []rune(m[e.in.CurrentSuggestionIndex()]); len(rest) > utf8.RuneCountInString(e.text()) {
			rest = rest[utf8.RuneCountInString(e.text()):]
			text = ansi.Truncate(text, at, "") + dimStyle.Render(ansi.Truncate(string(rest), max(width-at, 0), ""))
		}
	}
	return text, at
}

// list draws the suggestions, when there are several, for a box with inner columns; the first one is the lowest.
func (e *editor) list(inner int) []string {
	match := e.in.MatchedSuggestions()
	if len(match) < 2 {
		return nil
	}
	at := e.in.CurrentSuggestionIndex()
	from := max(min(at-maxShow/2, len(match)-maxShow), 0)
	match = match[from:min(from+maxShow, len(match))]
	var shown []Suggestion
	width := 0
	for _, m := range match {
		i := slices.IndexFunc(e.offered, func(s Suggestion) bool { return s.Line == m })
		shown = append(shown, e.offered[i])
		width = min(max(width, ansi.StringWidth(plain(e.offered[i].Word))), max(inner/2, 8))
	}
	count := ""
	if n := len(e.in.MatchedSuggestions()); n > maxShow {
		count = dimStyle.Render(fmt.Sprintf("  %d of %d", at+1, n))
	}
	out := []string{count}
	for i, s := range shown {
		word := ansi.Truncate(plain(s.Word), width, "…")
		word += strings.Repeat(" ", width-ansi.StringWidth(word))
		about := dimStyle.Render(ansi.Truncate(plain(s.About), max(inner-width-4, 0), "…"))
		if from+i == at {
			word = markStyle.Render("▸ " + word)
		} else {
			word = "  " + word
		}
		row := word + "  " + about
		if strings.TrimSpace(e.text()) != "" { // else the arrows bring back past commands
			keys := strings.Repeat(wheelUp, max(from+i-at, 0)) + strings.Repeat(wheelDn, max(at-from-i, 0))
			row = button(row, keys+"\t")
		}
		out = append([]string{row}, out...)
	}
	return out
}

var markStyle = lipgloss.NewStyle().Foreground(lipgloss.Yellow).Bold(true)
