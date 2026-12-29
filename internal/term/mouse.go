package term

// Mouse is how the agent has the terminal report the mouse: which events, and in which form. Each is the number of a private
// mode, or empty. Terminals have one of each at a time.
type Mouse struct{ events, form string }

// MouseReset switches off everything that Mouse knows.
const MouseReset = "\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l"

func (m *Mouse) follow(mode string, on bool) {
	what := &m.events
	switch mode {
	case "1005", "1006", "1015", "1016":
		if what = &m.form; !on && *what != mode {
			return
		}
	}
	if *what = ""; on {
		*what = mode
	}
}

// On sets a terminal to m that has none of them on.
func (m Mouse) On() (out string) {
	for _, mode := range []string{m.events, m.form} {
		if mode != "" {
			out += "\x1b[?" + mode + "h"
		}
	}
	return out
}
