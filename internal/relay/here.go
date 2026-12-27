package relay

import (
	"bytes"
	"errors"
	"os"
	"os/signal"
	"strings"
	"syscall"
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
	end := make(chan os.Signal, 1) // without this the terminal would stay raw
	signal.Notify(end, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(end)
	filter := term.NewInputFilter(term.NoLeader)
	filter.Capture(true)
	p := &popup{q: q, since: time.Now(), guard: guard}
	tick := time.NewTicker(50 * time.Millisecond) // also how long a lone Escape is held back
	defer tick.Stop()
	drawn, asked, fresh := "", time.Now(), false // fresh: something was read since the last tick
	for {
		cols, rows, err := pty.GetSize(int(tty.Fd()))
		if err != nil {
			return false, err
		}
		b := p.box(cols, rows, time.Now())
		if b == nil {
			return false, errors.New("this terminal is too small for the question")
		}
		if d := "\x1b[2J\x1b[H" + strings.Repeat("\r\n", rows-len(b)) + strings.Join(b, "\r\n"); d != drawn {
			tty.WriteString(d)
			drawn = d
		}
		var evs []term.Event
		select {
		case now := <-tick.C:
			if answered, yes := p.settled(now); answered {
				return yes, nil
			}
			if now.Sub(asked) >= time.Second {
				if asked = now; !open() {
					return false, ErrNoAnswer
				}
			}
			if !fresh {
				evs = filter.Flush()
			}
			fresh = false
		case k, ok := <-keys:
			if !ok {
				return false, ErrNoAnswer
			}
			evs, fresh = filter.Write(k), true
		case <-end:
			return false, ErrNoAnswer
		}
		now := time.Now()
		for _, e := range evs {
			if bytes.IndexByte(e.Data, 0x03) >= 0 {
				return false, ErrNoAnswer
			}
			if answered, yes := p.feed(e.Data, now); answered {
				return yes, nil
			}
		}
	}
}
