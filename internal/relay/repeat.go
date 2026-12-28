package relay

import (
	"bytes"
	"unicode"
	"unicode/utf8"
)

// A program draws a line as one character and "repeat it 146 times" (CSI 146 b). What is repeated is the last character
// that was printed, so whoever writes in between, or does not remember that character, changes the line.

// piece returns the size of the first piece of b, output of the sanitizer: a printed character r, a repetition (times > 0),
// or anything else.
func piece(b []byte) (size int, r rune, times int) {
	if b[0] != 0x1b {
		r, size = utf8.DecodeRune(b)
		if unicode.IsControl(r) || unicode.In(r, unicode.M, unicode.Cf) || r == utf8.RuneError { // a mark belongs to the character before it
			r = 0
		}
		return size, r, 0
	}
	if len(b) == 1 {
		return 1, 0, 0
	}
	i := 1
	switch b[1] {
	case ']': // a hyperlink: up to BEL or ESC \
		end := bytes.IndexAny(b[2:], "\a\x1b")
		if end < 0 {
			return len(b), 0, 0
		}
		if i = 2 + end; b[i] == 0x1b {
			i++
		}
	case '[':
		i = 2
		n, plain := 0, true
		for ; i < len(b) && b[i] < 0x40; i++ {
			if plain = plain && b[i] >= '0' && b[i] <= '9'; plain && n < 1000 {
				n = n*10 + int(b[i]-'0')
			}
		}
		if i < len(b) && b[i] == 'b' && plain {
			return i + 1, 0, max(min(n, 999), 1)
		}
	default:
		for i < len(b) && b[i] >= 0x20 && b[i] < 0x30 {
			i++
		}
	}
	return min(i+1, len(b)), 0, 0
}

// whole splits b before a character whose last bytes have not arrived.
func whole(b []byte) (now, later []byte) {
	for i := len(b) - 1; i >= 0 && i >= len(b)-3; i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				return b[:i], b[i:]
			}
			break
		}
	}
	return b, nil
}
