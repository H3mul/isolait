package term

import (
	"fmt"
	"strconv"
	"strings"
)

// EventKind says what the client should do with a piece of keyboard input.
type EventKind int

const (
	EvData        EventKind = iota // send Data to the agent
	EvDetach                       // leader then d
	EvPrompt                       // leader then :, the prompt opens
	EvPromptInput                  // bytes typed while the prompt is open
	EvPaste                        // a whole short paste for the agent that begins as a path does, without its markers
)

// Event is one decision of the input filter.
type Event struct {
	Kind EventKind
	Data []byte
}

// ParseLeader turns a setting such as "ctrl-\" into its control byte. Letters (either case) and @ [ \ ] ^ _ have
// a control byte; nothing else does.
func ParseLeader(s string) (byte, error) {
	rest, ok := strings.CutPrefix(s, "ctrl-")
	if !ok || len(rest) != 1 {
		return 0, fmt.Errorf(`leader %q must look like "ctrl-\" (ctrl- plus one character)`, s)
	}
	c := rest[0]
	switch {
	case c >= 'a' && c <= 'z':
		c -= 'a' - 'A'
		fallthrough
	case c >= '@' && c <= '_':
		b := c & 0x1f
		if b == 0x1b || b == 0x0d || b == 0x09 || b == 0x08 || b == 0x03 || b == 0x04 {
			return 0, fmt.Errorf("leader %q would collide with Escape, Enter, Tab, Backspace, Ctrl-C or Ctrl-D", s)
		}
		return b, nil
	}
	return 0, fmt.Errorf("leader %q: %q has no control byte", s, c)
}

var (
	pasteStart = []byte("\x1b[200~")
	pasteEnd   = []byte("\x1b[201~")
)

// InputFilter sits between the user's keyboard and the agent. It recognises the leader key (followed by d to
// detach or : for the prompt) only in real keyboard input, never inside a bracketed paste, so pasted text can
// not drive the client. The client keeps the real terminal in bracketed-paste mode itself; the filter strips
// the paste markers unless the agent asked for them (SetAgentPaste).
//
// A partly received escape sequence is held back between reads; Flush releases it after a short silence so a
// lone Escape keypress is not delayed. Keys in an encoding that the agent switched on are known too: they reach the
// agent as they came, and isolait's own prompts as a plain terminal would send them.
type InputFilter struct {
	leader              byte
	agentPaste          bool
	inPaste             bool
	afterLead           bool
	inPrompt            bool
	captured            bool         // a question is open: keys go to it, and a paste to nobody
	swallow             bool         // drop the rest of the paste that is under way
	pasteSent           bool         // the agent was told that a paste began
	held                []byte       // the start of an escape sequence, or of the marker that ends a paste
	eaten               map[int]bool // keys whose press isolait took: the agent does not get their release
	typed               bool         // the agent got something from the user, not only from the terminal; see TookTyped
	last                byte         // the byte before, to see where a string of the terminal starts and ends
	reply               int          // bytes that a string of the terminal may still have
	str, strNew, strEsc bool         //  a string of the terminal is under way, and nobody gets it
	kept                []byte       // a paste that can be a path, until its end; see EvPaste
	keeping             bool         // the paste under way can still be one
	alone               bool         // the next bytes start an event of their own
	events              []Event
}

// NewInputFilter returns a filter for the given leader byte.
func NewInputFilter(leader byte) *InputFilter {
	return &InputFilter{leader: leader, eaten: map[int]bool{}}
}

// NoLeader is a leader that no key gives.
const NoLeader = 0xff

// SetAgentPaste says whether the agent enabled bracketed paste, i.e. whether markers should reach it.
func (f *InputFilter) SetAgentPaste(on bool) { f.agentPaste = on }

// OpenPrompt sends the keys to the prompt.
func (f *InputFilter) OpenPrompt() { f.inPrompt = true }

// ClosePrompt returns to normal input after the prompt has finished.
func (f *InputFilter) ClosePrompt() { f.inPrompt = false }

// SetLeader changes the leader key.
func (f *InputFilter) SetLeader(leader byte) { f.leader = leader }

// Capture sends the keys to a question or a result, or back to the agent. The leader and d still detach. What is pasted meanwhile
// is dropped, and so is the rest of a paste that was under way.
func (f *InputFilter) Capture(on bool) {
	f.captured = on
	if on && f.inPaste {
		f.swallow = true
	}
	f.str, f.strEsc, f.reply = on && (f.str || f.reply > 0), on && f.strEsc, 0
}

// Pending reports whether bytes are held back waiting to see what they are.
func (f *InputFilter) Pending() bool { return len(f.held) > 0 || f.strNew || len(f.kept) > 0 }

// Write feeds keyboard bytes and returns the resulting events, with adjacent data merged.
func (f *InputFilter) Write(p []byte) []Event {
	f.events = f.events[:0]
	for _, b := range p {
		f.step(b)
	}
	return f.take()
}

// Flush releases a held Escape, alone or with one more key, as ordinary input. The start of a longer sequence, which nobody
// types, and of the marker that ends a paste stay held for the rest: without it a paste would never end.
func (f *InputFilter) Flush() []Event {
	f.events = f.events[:0]
	if f.strNew { // nothing followed: the user pressed Alt and this key
		f.str, f.strNew = false, false
	}
	f.unkeep()
	if n := len(f.held); !f.inPaste && n < 3 && (n < 2 || !f.captured) { // a question never gets the rest of a sequence as keys
		f.release()
	}
	return f.take()
}

// TookTyped reports whether a key, the mouse or a paste went to the agent since the last call. Answers of the terminal do not
// count: the agent can make it send them.
func (f *InputFilter) TookTyped() bool {
	t := f.typed
	f.typed = false
	return t
}

const oldMouse = "\x1b[M" // three bytes follow: the event, the column and the row

func (f *InputFilter) byUser(b []byte) bool {
	if len(b) > 2 && b[0] == 0x1b && b[1] == '[' { // one whole sequence
		f.last = 0
		if len(b) == 6 && b[2] == 'M' {
			return (b[3]-32)&35 != 35
		}
		switch params, final := b[2:len(b)-1], b[len(b)-1]; {
		case final == 'M' || final == 'm': // but not the pointer that only moves
			n, _, _ := strings.Cut(strings.TrimPrefix(string(params), "<"), ";")
			cb, _ := strconv.Atoi(n)
			return cb&35 != 35
		case len(params) > 0 && params[0] >= '<':
			return false
		default:
			return strings.IndexByte("ABCDEFHPQSZ~u", final) >= 0
		}
	}
	yes := false
	for _, c := range b {
		switch {
		case f.last == 0x1b && strings.IndexByte("P]_^X", c) >= 0:
			f.reply = 4096
		case f.reply > 0:
			if f.reply--; c == 0x07 || f.last == 0x1b {
				f.reply = 0
			}
		case c != 0x1b:
			yes = true
		}
		f.last = c
	}
	return yes
}

func (f *InputFilter) take() []Event {
	out := make([]Event, len(f.events))
	copy(out, f.events)
	return out
}

func (f *InputFilter) addData(kind EventKind, b ...byte) {
	if kind == EvData {
		f.typed = f.typed || f.byUser(b)
	}
	if n := len(f.events); n > 0 && f.events[n-1].Kind == kind && !f.alone {
		f.events[n-1].Data = append(f.events[n-1].Data, b...)
		return
	}
	f.alone = false
	f.events = append(f.events, Event{Kind: kind, Data: append([]byte(nil), b...)})
}

func (f *InputFilter) add(kind EventKind) { f.events = append(f.events, Event{Kind: kind}) }

// plain handles bytes that are not part of a paste marker.
func (f *InputFilter) plain(bs ...byte) {
	for _, b := range bs {
		switch {
		case f.inPaste:
			f.dest(b)
		case f.inPrompt:
			f.addData(EvPromptInput, b)
		case f.afterLead:
			f.afterLead = false
			switch b {
			case 'd':
				f.add(EvDetach)
			case ':':
				f.inPrompt = !f.captured // while captured, the client decides (OpenPrompt)
				f.add(EvPrompt)
			case f.leader:
				f.dest(f.leader) // leader twice sends one literal leader byte
			}
			// any other key after the leader is swallowed
		case b == f.leader:
			f.afterLead = true
		default:
			f.dest(b)
		}
	}
}

// dest sends a byte to the prompt when it is open, else to the agent.
func (f *InputFilter) dest(b byte) {
	switch {
	case f.inPaste && (f.swallow || f.captured):
	case f.inPrompt || f.captured:
		f.addData(EvPromptInput, b)
	case f.inPaste && f.keeping && len(f.kept) < maxPath && (len(f.kept) > 0 || strings.IndexByte("/'\"\\", b) >= 0):
		f.kept = append(f.kept, b)
	default:
		f.unkeep()
		f.addData(EvData, b)
	}
}

const maxPath = 4096 // a longer paste is no path

// unkeep gives the agent what is kept of a paste, which is no path or takes too long.
func (f *InputFilter) unkeep() {
	if len(f.kept) > 0 {
		f.addData(EvData, f.kept...)
	}
	f.kept, f.keeping = nil, false
}

const maxSeq = 64 // a longer sequence of the terminal is no key

func (f *InputFilter) step(b byte) {
	if f.inPaste {
		f.paste(b)
		return
	}
	if f.str {
		f.strNew = false
		switch {
		case f.strEsc: // ESC and \ end it; anything else begins anew
			if f.str, f.strEsc = false, false; b == '\\' {
				return
			}
			f.step(0x1b)
		case b == 0x1b:
			f.strEsc = true
			return
		case b >= 0x20 && b != 0x7f:
			return
		default:
			if f.str = false; b == 0x07 {
				return
			}
		}
	}
	switch n := len(f.held); {
	case n >= 3 && string(f.held[:3]) == oldMouse && b >= 0x20:
		if f.held = append(f.held, b); n == 5 {
			seq := f.held
			f.held = nil
			f.sequence(seq)
		}
	case n == 1 && f.captured && strings.IndexByte("P]_^X", b) >= 0: // an answer of the terminal, which is no key
		f.held, f.str, f.strNew = nil, true, true
	case n == 2 && b == 'M':
		f.held = append(f.held, b)
	case n == 0 && b != 0x1b:
		f.plain(b)
	case n == 0, n == 1 && b == '[', n > 1 && n < maxSeq && b >= 0x20 && b < 0x40:
		f.held = append(f.held, b)
	case n > 1 && b >= 0x40 && b < 0x7f:
		seq := append(f.held, b)
		f.held = nil
		f.sequence(seq)
	default: // not a sequence after all: what was held is ordinary input, then this byte starts afresh
		f.release()
		f.step(b)
	}
}

// paste looks for the marker that ends the paste.
func (f *InputFilter) paste(b byte) {
	if len(f.held) == 0 && b != 0x1b {
		f.plain(b)
		return
	}
	cand := append(append([]byte(nil), f.held...), b)
	if string(pasteEnd[:min(len(cand), len(pasteEnd))]) != string(cand) {
		f.release()
		f.step(b)
		return
	}
	if f.held = cand; len(cand) == len(pasteEnd) {
		f.held = nil
		f.marker()
	}
}

// release takes what is held as ordinary input.
func (f *InputFilter) release() {
	h := f.held
	f.held = nil
	if len(h) > 0 {
		f.escapeCancelsLeader(h[0])
		f.plain(h...)
	}
}

// sequence handles a complete one from the terminal.
func (f *InputFilter) sequence(seq []byte) {
	if string(seq) == string(pasteStart) {
		f.marker()
		return
	}
	k, ok := encodedKey(seq)
	mine := f.inPrompt || f.captured
	send := func() {
		if !mine {
			f.addData(EvData, seq...)
			return
		}
		if len(k.text) > 0 && !k.release { // each in an event of its own: Escape and y in one would look like Alt-y
			f.alone = true
			f.addData(EvPromptInput, k.text...)
			f.alone = true
		}
	}
	switch {
	case !ok: // an arrow key, the mouse, an answer of the terminal
		f.escapeCancelsLeader(0x1b)
		kind := EvData
		if mine {
			kind = EvPromptInput
		}
		f.addData(kind, seq...)
	case k.release && f.eaten[k.code]:
		delete(f.eaten, k.code)
	case k.release, k.only:
		send()
	case f.inPrompt:
		send()
	case f.afterLead && k.repeat && f.eaten[k.code]: // the leader is held down
	case f.afterLead:
		if len(k.text) == 1 && k.text[0] == f.leader { // twice: the agent gets it as its terminal sends it
			f.afterLead = false
			send()
			return
		}
		f.eaten[k.code] = true
		if len(k.text) == 1 {
			f.plain(k.text[0])
		}
		f.afterLead = false
	case len(k.text) == 1 && k.text[0] == f.leader:
		f.eaten[k.code] = true
		f.afterLead = true
	default:
		send()
	}
}

// escapeCancelsLeader makes an Escape after the leader cancel it rather than count as the command key.
func (f *InputFilter) escapeCancelsLeader(b byte) {
	if b == 0x1b && f.afterLead && !f.inPaste {
		f.afterLead = false
	}
}

// marker applies a complete paste start or end marker.
func (f *InputFilter) marker() {
	if f.inPaste {
		f.inPaste = false
		if len(f.kept) > 0 && !f.swallow {
			f.events, f.kept, f.typed = append(f.events, Event{Kind: EvPaste, Data: f.kept}), nil, true
		}
		f.unkeep()
		if f.pasteSent {
			f.addData(EvData, pasteEnd...)
		}
		f.swallow, f.pasteSent = false, false
		return
	}
	f.afterLead = false // the leader was not followed by a command: a paste cancels it
	f.inPaste = true
	f.swallow = f.captured
	f.keeping = !f.captured && !f.inPrompt
	if f.agentPaste && !f.inPrompt && !f.captured {
		f.pasteSent = true
		f.addData(EvData, pasteStart...)
	}
}
