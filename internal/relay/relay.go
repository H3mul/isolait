// Package relay is the client side of an attached session: it connects the user's terminal to the daemon's
// attach socket. Keyboard input goes through the leader-key filter, agent output through the sanitizer before
// it reaches the terminal, window-size changes are forwarded, and the terminal is put back the way it was when
// the session ends or the user detaches.
package relay

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/pty"
	"github.com/H3mul/isolait/internal/term"
)

// Options configures one attached session.
type Options struct {
	Conn   net.Conn        // the connected attach socket
	Hello  attach.HelloMsg // Mode (and Argv for exec); Cols, Rows and Term are filled in when empty
	Leader byte            // the leader key's control byte
	In     io.Reader       // keyboard input
	Out    io.Writer       // the terminal
	// TTY is the user's terminal. When set the relay puts it in raw mode, enables bracketed paste on it, reads
	// its size and follows SIGWINCH, and restores everything on return. Nil for tests and non-terminals.
	TTY *os.File
	// Winch delivers window-size changes; defaults to SIGWINCH when TTY is set. A test seam.
	Winch <-chan os.Signal
	// EscapeWait is how long a lone Escape is held back in case it starts a paste marker (default 50 ms).
	EscapeWait time.Duration
	// Prompt runs a command line typed in the leader prompt for the current session and returns the text to
	// show. Nil disables the prompt (leader then : does nothing).
	Prompt func(line string) string
	// History returns the commands that were run in the prompt, the last one at the end. Nil: none.
	History func() []string
	// Suggest returns what the last word of a line in the prompt can be. It may take its time. Nil: no suggestions.
	Suggest func(line string) []Suggestion
	// ResultHold is how long the prompt's result stays on screen before it closes (default 1.5 s).
	ResultHold time.Duration
	// Clipboard lets programs in the sandbox set the clipboard, shortly after the user did something there.
	Clipboard bool
	// Titles lets the agent set the title of the TTY, which gets its own back at the end.
	Titles bool
	// Name shows the name of the program in the foreground as that of this process, and an empty one brings the own name
	// back. Only while Titles holds. Nil: nothing is shown.
	Name func(name string)
	// Paste returns what the agent gets for a paste that can be a path. Nil: the paste as it is.
	Paste func(text []byte) []byte
	// Copied hears of what a program in the sandbox puts on the clipboard, before it gets there.
	Copied func(text []byte)
	// FollowUp has a question for the user that a command of the prompt left behind.
	FollowUp <-chan *FollowUp
	// AskGuard is how long a question ignores the keyboard (default attach.AskGuard).
	AskGuard time.Duration
}

// Result says how the session ended.
type Result struct {
	Exit     *attach.ExitInfo // the process ended
	Detached bool             // the user left with leader, d
}

// Run attaches until the process exits, the user detaches or the connection drops.
func Run(o Options) (Result, error) {
	conn := attach.NewConn(o.Conn)
	h := o.Hello
	if o.TTY != nil {
		if cols, rows, err := pty.GetSize(int(o.TTY.Fd())); err == nil {
			h.Cols, h.Rows = cols, rows
		}
	}
	if h.Term == "" {
		h.Term = os.Getenv("TERM")
	}
	if err := conn.SendJSON(attach.Hello, h); err != nil {
		return Result{}, err
	}
	f, err := conn.Recv()
	if err != nil {
		return Result{}, err
	}
	var reply attach.Reply
	if err := json.Unmarshal(f.Payload, &reply); err != nil {
		return Result{}, err
	}
	if !reply.OK {
		return Result{}, errors.New(reply.Error)
	}
	if o.EscapeWait == 0 {
		o.EscapeWait = 50 * time.Millisecond
	}
	if o.ResultHold == 0 {
		o.ResultHold = 1500 * time.Millisecond
	}

	if o.AskGuard == 0 {
		o.AskGuard = attach.AskGuard
	}

	s := &state{o: o, conn: conn, filter: term.NewInputFilter(o.Leader), done: make(chan struct{}), cols: h.Cols, rows: h.Rows}
	if s.cols < 1 || s.rows < 1 {
		s.cols, s.rows = 80, 24
	}
	s.screen = newScreen(s.cols, s.rows)
	defer func() { s.mu.Lock(); s.screen.close(); s.mu.Unlock() }()
	s.clip, s.titles = o.Clipboard, o.Titles
	s.san.Clipboard = func() bool { return s.clip && s.over.kind == closed && time.Since(s.touched) <= clipAfter }
	s.san.Copied = o.Copied
	s.san.Titles = o.Titles && o.TTY != nil
	defer func() { // no name that is still on its way comes later
		s.mu.Lock()
		defer s.mu.Unlock()
		s.titles = false
		s.nameLocked()
		s.o.Name = nil
	}()
	restore := s.enterTerminal()
	defer restore()

	go s.readOutput()
	go s.readInput()
	if o.TTY != nil {
		w := o.Winch
		if w == nil {
			ch := make(chan os.Signal, 1)
			signal.Notify(ch, syscall.SIGWINCH)
			defer signal.Stop(ch)
			w = ch
		}
		go s.followWindow(w)
		end := make(chan os.Signal, 1) // without this the terminal would stay raw
		signal.Notify(end, syscall.SIGTERM, syscall.SIGHUP)
		defer signal.Stop(end)
		go func() {
			select {
			case sig := <-end:
				s.finish(Result{}, fmt.Errorf("ended by a signal (%v); the session goes on", sig))
			case <-s.done:
			}
		}()
	}
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.result, s.err
}

type state struct {
	o      Options
	conn   *attach.Conn
	filter *term.InputFilter
	san    term.Sanitizer

	cols, rows int
	over       overlay
	closes     int // counts the overlays that closed, so that a timer of an old one does nothing
	screen     *screen
	searching  bool             // Suggest runs
	cut        []byte           // the start of a character of the agent whose rest has not arrived
	drewOver   bool             // the terminal has printed something of isolait since the agent's last character
	touched    time.Time        // when the agent last got a key, the mouse or a paste
	asked      *attach.Question // the question that has no answer yet
	follow     *FollowUp        // a question of isolait itself, which comes after it
	note       string           // what came of that one, to be shown
	clip       bool             // the clipboard may be set
	titles     bool             // the agent's title is wanted; san.Titles follows when nothing is open
	name       string           // the program in the foreground

	mu     sync.Mutex // guards filter, san, size, over, screen, asked, result, err and timer
	outMu  sync.Mutex // serialises writes to the terminal
	result Result
	err    error
	once   sync.Once
	done   chan struct{}
	timer  *time.Timer
}

// finish settles the result; the first caller wins. The last frames are sent after that, so that the daemon hanging up in
// answer to one cannot change the result.
func (s *state) finish(r Result, err error, last ...attach.Frame) {
	s.once.Do(func() {
		s.mu.Lock()
		s.result, s.err = r, err
		s.mu.Unlock()
		for _, f := range last {
			s.conn.Send(f)
		}
		close(s.done)
	})
}

func (s *state) writeOut(b []byte) {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	s.o.Out.Write(b)
}

// enterTerminal makes the real terminal raw and bracketed-paste-enabled and returns the function that undoes it.
func (s *state) enterTerminal() func() {
	if s.o.TTY == nil {
		return func() {}
	}
	fd := int(s.o.TTY.Fd())
	old, err := pty.MakeRaw(fd)
	if err != nil {
		return func() {}
	}
	// The terminal always wraps pastes in markers, whatever the agent wants, so pasted text can never be
	// mistaken for typed keys; the input filter strips the markers unless the agent asked for them.
	on := "\x1b[?2004h"
	if s.o.Titles {
		on += titleKeep
	}
	s.writeOut([]byte(on))
	return func() {
		s.mu.Lock()
		s.asked, s.follow, s.note = nil, nil, ""
		s.closeLocked() // leave the overlay if the session ended while it was open
		alt, keys := s.san.Modes().AltScreen, s.san.Modes().Keys
		title := s.titleBackLocked()
		s.mu.Unlock()
		seq := "\x1b[?2004l"        // our own paste mode
		if !alt && keys.Has(true) { // a terminal keeps them for the next program with a full screen
			seq += "\x1b[?1049h"
			alt = true
		}
		if alt {
			seq += keys.Off(true) + "\x1b[?1049l" // leave the agent's alternate screen
		}
		seq += keys.Off(false)
		// leave the terminal usable whatever the agent left on: mouse reporting, keypad modes, hidden cursor, colours
		seq += term.MouseReset + "\x1b[?1l\x1b>\x1b[?25h\x1b[0m"
		s.writeOut([]byte(seq + title))
		pty.Restore(fd, old)
	}
}

func (s *state) readOutput() {
	for {
		f, err := s.conn.Recv()
		if err != nil {
			s.finish(Result{}, nil) // the daemon closed the connection: the session is over
			return
		}
		switch f.Type {
		case attach.Data:
			s.mu.Lock()
			clean, cut := whole(append(s.cut, s.san.Write(f.Payload)...)) // half a character would be lost when an overlay opens now
			s.cut = append([]byte(nil), cut...)
			s.filter.SetAgentPaste(s.san.Modes().BracketedPaste)
			if s.over.kind != closed {
				s.holdLocked(clean) // the overlay owns the last rows: show the agent's output once it closes
			} else {
				s.agentOut(clean)
			}
			s.mu.Unlock()
		case attach.Ask:
			var q attach.Question
			if json.Unmarshal(f.Payload, &q) == nil {
				s.ask(q)
			}
		case attach.Settings:
			var m attach.SettingsMsg
			if json.Unmarshal(f.Payload, &m) == nil {
				s.mu.Lock()
				s.settingsLocked(m)
				s.mu.Unlock()
			}
		case attach.Name:
			s.mu.Lock()
			s.name = string(f.Payload)
			s.nameLocked()
			s.mu.Unlock()
		case attach.Exit:
			var e attach.ExitInfo
			json.Unmarshal(f.Payload, &e)
			s.finish(Result{Exit: &e}, nil)
			return
		}
	}
}

const titleKeep = "\x1b[22;2t" // the terminal keeps its title, if it can

// titleBackLocked gives the terminal its own title back, if the agent's could reach it.
func (s *state) titleBackLocked() string {
	switch {
	case !s.san.Titles:
		return ""
	case s.san.Modes().Title != "": // for a terminal that did not keep its own
		return term.SetTitle("") + "\x1b[23;2t"
	}
	return "\x1b[23;2t"
}

// settingsLocked takes the settings of a reloaded config.
func (s *state) settingsLocked(m attach.SettingsMsg) {
	if leader, err := term.ParseLeader(m.Leader); err == nil {
		s.filter.SetLeader(leader)
	}
	s.clip, s.titles = m.Clipboard, m.Titles
	s.titlesLocked()
	s.nameLocked()
}

// titlesLocked lets the agent's titles through from now on, or no longer. While an overlay is open it waits: the output that is
// held can have a title.
func (s *state) titlesLocked() {
	if s.o.TTY == nil || s.over.kind != closed || s.titles == s.san.Titles {
		return
	}
	if !s.titles {
		s.writeOut([]byte(s.titleBackLocked()))
	} else if s.writeOut([]byte(titleKeep)); s.san.Modes().Title != "" {
		s.writeOut([]byte(term.SetTitle(s.san.Modes().Title)))
	}
	s.san.Titles = s.titles
}

func (s *state) nameLocked() {
	switch {
	case s.o.Name == nil:
	case s.titles:
		s.o.Name(s.name)
	default:
		s.o.Name("")
	}
}

func (s *state) readInput() {
	buf := make([]byte, 4096)
	for {
		n, err := s.o.In.Read(buf)
		if n > 0 {
			s.mu.Lock()
			evs, now := s.filter.Write(buf[:n]), time.Now()
			s.touchedLocked(now)
			pending := s.filter.Pending()
			s.mu.Unlock()
			if s.apply(evs, now) {
				return
			}
			if pending { // maybe the start of a paste marker, maybe a lone Escape: decide after a short silence
				s.armFlush()
			}
		}
		if err != nil {
			s.finish(Result{}, nil)
			return
		}
	}
}

// clipAfter is how long after a key or the mouse the clipboard may be set, so that nothing changes it behind the user's back.
const clipAfter = 2 * time.Second

func (s *state) touchedLocked(now time.Time) {
	if s.filter.TookTyped() {
		s.touched = now
	}
}

func (s *state) armFlush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer = time.AfterFunc(s.o.EscapeWait, func() {
		s.mu.Lock()
		evs := s.filter.Flush()
		s.touchedLocked(time.Now())
		s.mu.Unlock()
		s.apply(evs, time.Now())
	})
}

// apply carries out the filter's decisions on what was read at now; it reports whether the session is over.
func (s *state) apply(evs []term.Event, now time.Time) bool {
	for _, e := range evs {
		switch e.Kind {
		case term.EvData:
			s.conn.Send(attach.Frame{Type: attach.Data, Payload: e.Data})
		case term.EvPaste:
			if s.o.Paste != nil {
				e.Data = s.o.Paste(e.Data)
			}
			s.conn.Send(attach.Frame{Type: attach.Data, Payload: e.Data})
		case term.EvDetach:
			s.finish(Result{Detached: true}, nil, attach.Frame{Type: attach.Detach})
			return true
		case term.EvPrompt:
			s.openPrompt()
		case term.EvPromptInput:
			s.overlayInput(e.Data, now)
		}
	}
	return false
}

func (s *state) followWindow(w <-chan os.Signal) {
	for {
		select {
		case <-w:
			if cols, rows, err := pty.GetSize(int(s.o.TTY.Fd())); err == nil {
				s.mu.Lock()
				s.resizeLocked(cols, rows)
				s.mu.Unlock()
				s.conn.Send(attach.Frame{Type: attach.Resize, Payload: attach.ResizePayload(cols, rows)})
			}
		case <-s.done:
			return
		}
	}
}
