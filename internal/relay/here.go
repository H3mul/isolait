package relay

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/pty"
	"github.com/H3mul/isolait/internal/term"
)

// ErrNoAnswer says that the question was left open or ended elsewhere.
var ErrNoAnswer = errors.New("not answered here")

// AskHere puts q on a terminal that is not attached to its session, in the same popup with the same guard. open is asked
// each second whether the question still waits. Ctrl-C leaves it open.
func AskHere(tty *os.File, q attach.Question, guard time.Duration, open func() bool) (yes bool, err error) {
	old, err := pty.MakeRaw(int(tty.Fd()))
	if err != nil {
		return false, err
	}
	defer pty.Restore(int(tty.Fd()), old)
	tty.WriteString("\x1b[?1049h\x1b[?2004h\x1b[?25l")
	defer tty.WriteString("\x1b[?25h\x1b[?2004l\x1b[?1049l")

	keys := make(chan []byte)
	go func() { // ends with the process
		for {
			b := make([]byte, 1024)
			n, err := tty.Read(b)
			if err != nil {
				close(keys)
				return
			}
			keys <- b[:n]
		}
	}()
	filter := term.NewInputFilter(0)
	filter.Capture(true)
	p := &popup{q: q, since: time.Now(), guard: guard}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		cols, rows, err := pty.GetSize(int(tty.Fd()))
		if err != nil {
			return false, err
		}
		b := p.box(cols, rows, time.Now())
		if b == nil {
			return false, errors.New("this terminal is too small for the question")
		}
		tty.WriteString("\x1b[2J\x1b[H" + strings.Repeat("\r\n", rows-len(b)) + strings.Join(b, "\r\n"))
		var in []byte
		select {
		case <-tick.C:
			if !open() {
				return false, ErrNoAnswer
			}
			for _, e := range filter.Flush() {
				in = append(in, e.Data...)
			}
		case k, ok := <-keys:
			if !ok || bytes.IndexByte(k, 0x03) >= 0 {
				return false, ErrNoAnswer
			}
			for _, e := range filter.Write(k) {
				in = append(in, e.Data...)
			}
		}
		if answered, yes := p.feed(in, time.Now()); answered {
			return yes, nil
		}
	}
}
