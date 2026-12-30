package relay

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/term"
)

// maxHeld bounds the agent output kept while an overlay is open; beyond it chunks are dropped and the agent is
// asked to repaint when the overlay closes.
const maxHeld = 4 << 20

// resultWait is how long a result of several rows stays when nobody presses a key.
const resultWait = 30 * time.Second

// overlay is what isolait draws at the bottom of the terminal, over the agent: the leader prompt, the result of its
// command, or a question.
//
// On a normal screen it opens on the terminal's alternate screen with a copy of the agent's screen behind it, so closing
// it brings the agent's screen back exactly as it was. When the agent itself is on the alternate screen (which cannot be
// nested) the overlay overwrites the last rows between a saved and a restored cursor, puts them back from the copy, and
// the agent is asked to repaint. Agent output is held while an overlay is open so it cannot draw over it.
type overlay struct {
	kind    kind
	own     bool                          // opened on the alternate screen
	behind  []string                      // the agent's screen when the overlay opened; nil: unknown
	covered int                           // rows drawn at the bottom; -1: the whole screen has to be drawn
	draw    func(cols, rows int) []string // the command that runs, or its result
	pop     *popup
	editor  editor
	held    [][]byte
	heldLen int
	dropped bool
	timer   *time.Timer
	mouse   mouse
	mousing bool // the terminal reports the mouse to isolait, and not as the agent wants
}

type kind int

const (
	closed   kind = iota
	prompt        // the user types a command
	busy          // it runs, or its result of one row is showing; the keyboard is the agent's again
	result        // a result of several rows, until a key is pressed
	question      // isolait asks
)

// openLocked starts an overlay. The caller draws it.
func (s *state) openLocked(k kind) {
	s.over = overlay{kind: k, own: !s.san.Modes().AltScreen, behind: s.screen.rows()}
	s.drewOver = true
	if s.over.own {
		s.over.covered = -1
		s.writeOut([]byte("\x1b[?1049h\x1b[?6l\x1b[2J"))
	} else {
		s.writeOut([]byte("\x1b7\x1b[?6l")) // rows count from the top of the screen, also when the agent scrolls a part of it
	}
	s.mouseLocked(true)
}

// mouseLocked has the terminal report the mouse for a box that takes the keys, or again as the agent has set it.
func (s *state) mouseLocked(on bool) {
	if s.over.mousing = on; on {
		s.writeOut([]byte(mouseOn))
	} else {
		s.writeOut([]byte(term.MouseReset + s.san.Modes().Mouse.On()))
	}
}

// drawLocked paints lines on the last rows, and above them the rows of the agent that are no longer covered. column is
// where the cursor stands, up rows above the last one; 0 hides it.
func (s *state) drawLocked(lines []string, column, up int) {
	if len(lines) > s.rows {
		lines = lines[len(lines)-s.rows:]
	}
	lines = s.over.mouse.take(lines)
	o, top := &s.over, s.rows-len(lines)
	from := min(top, s.rows-o.covered)
	if o.covered < 0 {
		from = 0
	}
	var b strings.Builder
	b.WriteString("\x1b[?25l")
	for r := from; r < s.rows; r++ {
		row := ""
		if r >= top {
			row = lines[r-top]
		} else if r < len(o.behind) {
			row = o.behind[r]
		}
		fmt.Fprintf(&b, "\x1b[%d;1H\x1b[0m\x1b[2K%s\x1b[0m", r+1, row)
	}
	if column > 0 {
		fmt.Fprintf(&b, "\x1b[%d;%dH\x1b[?25h", s.rows-up, column)
	}
	o.covered = len(lines)
	s.writeOut([]byte(b.String()))
}

// redrawLocked paints the overlay as it is now.
func (s *state) redrawLocked() {
	switch s.over.kind {
	case prompt:
		s.drawLocked(promptLines(&s.over.editor, s.cols, s.rows))
	case busy, result:
		s.drawLocked(s.over.draw(s.cols, s.rows), 0, 0)
	case question:
		if b := s.over.pop.box(s.cols, s.rows, time.Now()); b != nil {
			s.drawLocked(b, 0, 0)
		} else {
			s.closeLocked() // the terminal became too small; it comes back when there is room
		}
	}
}

// closeLocked removes the overlay, puts the cursor and the screen back, and releases the held output. A question that
// came meanwhile is shown then.
func (s *state) closeLocked() {
	o := s.over
	if o.kind == closed {
		return
	}
	if o.timer != nil {
		o.timer.Stop()
	}
	if o.own {
		s.writeOut([]byte("\x1b[?1049l"))
	} else {
		s.drawLocked(nil, 0, 0)
		s.writeOut([]byte("\x1b[1;1H\x1b8")) // the last row may be full: not every terminal forgets with ESC 8 that the next character wraps
	}
	if s.san.Modes().CursorHidden {
		s.writeOut([]byte("\x1b[?25l"))
	} else {
		s.writeOut([]byte("\x1b[?25h"))
	}
	if !o.own || o.dropped {
		s.conn.Send(attach.Frame{Type: attach.Redraw}) // the last rows were overwritten, or output was lost
	}
	s.over = overlay{}
	s.closes++
	for _, h := range o.held {
		s.agentOut(h)
	}
	if o.mousing {
		s.mouseLocked(false) // last, as some of the held output may be lost
	}
	s.filter.ClosePrompt()
	s.filter.Capture(false)
	s.titlesLocked()
	if o.kind != question {
		s.showLocked()
	}
}

// agentOut writes output of the agent to the terminal and to the copy of its screen.
func (s *state) agentOut(b []byte) {
	if s.drewOver {
		b = s.firstRepeat(b)
	}
	s.screen.write(b)
	s.writeOut(b)
}

// firstRepeat writes out a repetition that comes before any character: the last one that the terminal has printed is
// isolait's, from an overlay, and not the agent's.
func (s *state) firstRepeat(b []byte) []byte {
	for i := 0; i < len(b); {
		size, r, times := piece(b[i:])
		if times > 0 && s.screen.last != 0 {
			s.drewOver = false
			return slices.Concat(b[:i], []byte(strings.Repeat(string(s.screen.last), times)), b[i+size:])
		}
		if r != 0 {
			s.drewOver = false
			break
		}
		i += size
	}
	return b
}

func (s *state) openPrompt() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.o.Prompt == nil {
		s.filter.ClosePrompt()
		return
	}
	if s.over.kind == question { // only an answer closes it
		return
	}
	s.closeLocked()            // a result that is still showing
	if s.over.kind != closed { // a question was waiting for it: it goes first
		s.filter.ClosePrompt()
		return
	}
	s.filter.OpenPrompt()
	s.openLocked(prompt)
	if s.o.History != nil {
		s.over.editor = newEditor(s.o.History()...)
	} else {
		s.over.editor = newEditor()
	}
	s.redrawLocked()
}

// suggestLocked looks for suggestions for the line as it is now, one search at a time. The user can go on typing.
func (s *state) suggestLocked() {
	line := s.over.editor.text()
	if s.o.Suggest == nil || s.searching || line == "" || s.over.editor.recalled() {
		return
	}
	s.searching = true
	go func() {
		got := s.o.Suggest(line)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.searching = false
		switch {
		case s.over.kind != prompt:
		case s.over.editor.text() == line:
			s.over.editor.offer(got)
			s.redrawLocked()
		default:
			s.suggestLocked()
		}
	}()
}

// overlayInput takes the keys that do not go to the agent.
func (s *state) overlayInput(data []byte, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over.kind == closed {
		if s.o.Prompt == nil { // the leader opened no prompt, so what was typed after it is ordinary input for the agent
			s.conn.Send(attach.Frame{Type: attach.Data, Payload: data})
		}
		return
	}
	k, n := s.over.kind, s.closes
	s.over.mouse.keys(data, s.rows, k == prompt, func(b []byte) bool {
		s.boxInput(b, now)
		return s.over.kind != k || s.closes != n // the rest was not meant for what is there now
	})
}

// boxInput gives keys to the box that is open.
func (s *state) boxInput(data []byte, now time.Time) {
	switch s.over.kind {
	case prompt:
		switch act, changed := s.over.editor.feed(data); {
		case act == actDismiss:
			s.closeLocked()
		case act == actRun:
			s.over.kind = busy
			line := mark + plain(s.over.editor.text())
			s.over.draw = func(cols, rows int) []string { return commandLines(line, dimStyle, cols, rows) }
			s.mouseLocked(false)
			s.filter.ClosePrompt() // keyboard goes back to the agent while the result is showing
			go s.runPrompt(s.over.editor.text())
		case changed:
			s.redrawLocked()
			s.suggestLocked()
		}
	case result:
		s.closeLocked()
	case question:
		p := s.over.pop
		if answered, yes := p.feed(data, now); answered {
			s.answerLocked(yes)
			return
		}
		if p.alone {
			time.AfterFunc(aloneFor, s.unless(func() {
				if answered, yes := p.settled(time.Now()); answered {
					s.answerLocked(yes)
				}
			}))
		}
		s.redrawLocked()
	}
}

func (s *state) answerLocked(yes bool) {
	if f := s.over.pop.own; f != nil {
		s.closeLocked()
		s.settleLocked(f, yes, true)
		return
	}
	s.sendAnswer(attach.AnswerMsg{ID: s.over.pop.q.ID, Yes: yes})
	s.asked = nil
	s.closeLocked()
}

func (s *state) sendAnswer(a attach.AnswerMsg) {
	b, _ := json.Marshal(a)
	s.conn.Send(attach.Frame{Type: attach.Answer, Payload: b})
}

func (s *state) runPrompt(line string) {
	text := s.o.Prompt(line) // outside the lock: it may talk to the daemon
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case s.follow = <-s.o.FollowUp:
	default:
	}
	if s.over.kind != busy {
		s.showLocked()
		return
	}
	s.resultLocked(text)
}

// resultLocked shows what a command printed, in place of the command.
func (s *state) resultLocked(text string) {
	hold := s.o.ResultHold
	stay, draw := resultLines(text, s.cols, s.rows)
	if s.over.draw = draw; stay {
		s.over.kind, hold = result, resultWait
		s.mouseLocked(true)
		s.filter.Capture(true)
	}
	s.redrawLocked()
	s.over.timer = time.AfterFunc(hold, s.unless(func() { s.closeLocked() }))
}

// unless returns f for a timer of the overlay that is open now: it does nothing when that one has closed.
func (s *state) unless(f func()) func() {
	n := s.closes
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closes == n && s.over.kind != closed {
			f()
		}
	}
}

// ask takes a question from the daemon, or takes the open one back.
func (s *state) ask(q attach.Question) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.asked != nil && s.asked.ID == q.ID {
		return
	}
	s.asked = nil
	if s.over.kind == question && s.over.pop.own == nil {
		s.closeLocked()
	}
	if q.ID != "" {
		s.asked = &q
		s.writeOut([]byte("\a"))
	}
	s.showLocked()
}

// FollowUp is a question of isolait itself after a command of the prompt. It is asked in this terminal only: the daemon does not
// know of it, and it is gone when the terminal detaches.
type FollowUp struct {
	Question attach.Question
	// Answer goes on with the answer and returns what there is to show. shown is false when the question did not fit.
	Answer func(yes, shown bool) string
}

// settleLocked ends the question f.
func (s *state) settleLocked(f *FollowUp, yes, shown bool) {
	s.follow = nil
	go func() {
		text := f.Answer(yes, shown) // outside the lock: it talks to the daemon
		s.mu.Lock()
		defer s.mu.Unlock()
		s.note = text
		s.showLocked()
	}()
	s.showLocked()
}

// showLocked shows the question that waits, if there is one and nothing else is open. One that does not fit is
// given back at once. After it comes one of isolait itself, and then what came of that.
func (s *state) showLocked() {
	if s.over.kind != closed {
		return
	}
	p := &popup{since: time.Now()}
	switch {
	case s.asked != nil:
		p.q = *s.asked
	case s.follow != nil:
		p.q, p.own = s.follow.Question, s.follow
	case s.note != "":
		text := s.note
		s.note = ""
		s.openLocked(busy)
		s.mouseLocked(false)
		s.resultLocked(text)
		return
	default:
		return
	}
	p.guard = cmp.Or(p.q.Guard, s.o.AskGuard)
	if p.box(s.cols, s.rows, p.since) == nil {
		if p.own != nil {
			s.settleLocked(p.own, false, false)
			return
		}
		s.sendAnswer(attach.AnswerMsg{ID: s.asked.ID, Unshown: true})
		s.asked = nil
		s.showLocked() // what waits behind it
		return
	}
	s.openLocked(question)
	s.over.pop = p
	s.filter.ClosePrompt()
	s.filter.Capture(true)
	s.redrawLocked()
	s.countdown()
}

// countdown redraws the question each second until its keys work.
func (s *state) countdown() {
	left := s.over.pop.guard - time.Since(s.over.pop.since)
	if left <= 0 {
		return
	}
	s.over.timer = time.AfterFunc(min(left, (left-1)%time.Second+1), s.unless(func() {
		s.redrawLocked()
		if s.over.kind == question {
			s.countdown()
		}
	}))
}

func (s *state) holdLocked(b []byte) {
	if s.over.heldLen+len(b) > maxHeld {
		s.over.dropped = true
		return
	}
	s.over.held = append(s.over.held, b)
	s.over.heldLen += len(b)
}

// resizeLocked follows the terminal's size.
func (s *state) resizeLocked(cols, rows int) {
	s.cols, s.rows = cols, rows
	s.screen.resize(cols, rows)
	if s.over.kind == closed {
		s.showLocked()
		return
	}
	s.over.behind, s.over.covered, s.over.mouse.down = s.screen.rows(), -1, nil
	s.redrawLocked()
}
