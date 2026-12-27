package term

import (
	"strconv"
	"strings"
	"unicode"
)

// An agent can switch the terminal to another key encoding: the kitty keyboard protocol (CSI code;modifiers u) or xterm's
// modifyOtherKeys (CSI 27;modifiers;code ~). encodedKey reads both, so that isolait knows its keys in each of them.

type key struct {
	text    []byte // what a plain terminal would send for it; empty for a key that has no such form
	code    int
	release bool
	repeat  bool
	only    bool // Shift, Ctrl and the like by itself
}

const (
	modShift = 1
	modAlt   = 2
	modCtrl  = 4
)

// functional are the keys of the kitty protocol that have a number of their own and that isolait uses.
var functional = map[int]string{57414: "\r", 57417: "\x1b[D", 57418: "\x1b[C"} // Enter and the arrows of the keypad

// encodedKey reads the complete sequence seq (ESC [ ... final). ok is false when it is not a key in one of the two forms.
func encodedKey(seq []byte) (k key, ok bool) {
	final, fields := seq[len(seq)-1], strings.Split(string(seq[2:len(seq)-1]), ";")
	switch {
	case final == '~' && len(fields) == 3 && fields[0] == "27":
		fields = []string{fields[2], fields[1]}
	case final != 'u' || len(fields) > 3:
		return key{}, false
	}
	num := func(field, sub int) int { // 0: not there
		if field >= len(fields) {
			return 0
		}
		p := strings.Split(fields[field], ":")
		if sub >= len(p) {
			return 0
		}
		n, err := strconv.Atoi(p[sub])
		if err != nil {
			return 0
		}
		return n
	}
	k.code = num(0, 0)
	if k.code <= 0 || k.code > unicode.MaxRune {
		return key{}, false
	}
	mods := max(num(1, 0)-1, 0)
	k.repeat, k.release = num(1, 1) == 2, num(1, 1) == 3
	k.only = k.code >= 57441 && k.code <= 57454 || k.code >= 57358 && k.code <= 57360
	if f, is := functional[k.code]; is {
		k.text = []byte(f)
		return k, true
	}
	if k.code >= 57399 && k.code <= 57408 { // digits of the keypad
		k.text = []byte{byte('0' + k.code - 57399)}
		return k, true
	}
	if k.code >= 57344 && k.code <= 63743 {
		return k, true
	}
	r, shifted := rune(k.code), rune(num(0, 1))
	if mods&modShift != 0 {
		if shifted != 0 {
			r = shifted
		} else {
			r = unicode.ToUpper(r)
		}
	}
	if t := num(2, 0); t != 0 && mods&(modCtrl|modAlt) == 0 { // the text that the key types
		r = rune(t)
	}
	if mods&modCtrl != 0 {
		c, is := control(r)
		if !is {
			c, is = control(rune(k.code))
		}
		if !is {
			return k, true
		}
		r = rune(c)
	}
	k.text = []byte(string(r))
	if mods&modAlt != 0 {
		k.text = append([]byte{0x1b}, k.text...)
	}
	return k, true
}

// control is what a plain terminal sends for Ctrl with r.
func control(r rune) (byte, bool) {
	switch u := unicode.ToUpper(r); {
	case u >= '@' && u <= '_':
		return byte(u) & 0x1f, true
	case r == ' ':
		return 0, true
	case r == '/':
		return 0x1f, true
	case r == 0x1b || r == '\r' || r == '\t' || r == 0x7f:
		return byte(r), true
	}
	return 0, false
}

// Keys is what the agent has switched on, so that it can be undone, and done again on a fresh terminal.
type Keys struct {
	kitty [2][]int // the flags pushed on the normal and on the other screen: a terminal keeps a stack for each
	set   [2]int   // flags set without a push
	other int      // modifyOtherKeys
}

const maxKeyStack = 16

func (k *Keys) follow(body string, final byte, screen int) {
	if body == "" {
		return
	}
	p := strings.Split(body[1:], ";")
	n := func(i, missing int) int {
		if i < len(p) {
			if v, err := strconv.Atoi(p[i]); err == nil && v >= 0 && v < 1000 {
				return v
			}
		}
		return missing
	}
	st := &k.kitty[screen]
	switch {
	case final == 'u' && body[0] == '>':
		if len(*st) == maxKeyStack {
			*st = append((*st)[:0:0], (*st)[1:]...)
		}
		*st = append((*st)[:len(*st):len(*st)], n(0, 0))
	case final == 'u' && body[0] == '<':
		*st = (*st)[:max(len(*st)-max(n(0, 1), 1), 0)]
	case final == 'u' && body[0] == '=':
		cur := &k.set[screen]
		if len(*st) > 0 {
			*st = append([]int(nil), *st...)
			cur = &(*st)[len(*st)-1]
		}
		switch f := n(0, 0); n(1, 1) {
		case 1:
			*cur = f
		case 2:
			*cur |= f
		case 3:
			*cur &^= f
		}
	case body[0] == '>' && final == 'm' && n(0, 4) == 4:
		k.other = n(1, 0)
	case body[0] == '>' && final == 'n' && n(0, 4) == 4:
		k.other = 0
	}
}

func screenOf(alt bool) int {
	if alt {
		return 1
	}
	return 0
}

// Has says whether the agent has switched something on that belongs to one screen only.
func (k Keys) Has(alt bool) bool { return len(k.kitty[screenOf(alt)]) > 0 || k.set[screenOf(alt)] != 0 }

// On switches a fresh terminal, which shows the screen, to what the agent has there.
func (k Keys) On(alt bool) string {
	i, out := screenOf(alt), ""
	if k.set[i] != 0 {
		out += "\x1b[=" + strconv.Itoa(k.set[i]) + "u"
	}
	for _, f := range k.kitty[i] {
		out += "\x1b[>" + strconv.Itoa(f) + "u"
	}
	if k.other != 0 {
		out += "\x1b[>4;" + strconv.Itoa(k.other) + "m"
	}
	return out
}

// Off undoes on the screen that shows what the agent has switched on there, and no more: the rest is the user's.
func (k Keys) Off(alt bool) string {
	i, out := screenOf(alt), ""
	if n := len(k.kitty[i]); n > 0 {
		out += "\x1b[<" + strconv.Itoa(n) + "u"
	}
	if k.set[i] != 0 {
		out += "\x1b[=0u"
	}
	if k.other != 0 {
		out += "\x1b[>4m"
	}
	return out
}
