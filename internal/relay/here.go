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
	"golang.org/x/sys/unix"
)

// ErrNoAnswer says that the question was left open or ended elsewhere.
var ErrNoAnswer = errors.New("not answered here")

// ErrTooSmall says that the question was not shown.
var ErrTooSmall = errors.New("this terminal is too small for the question")

// AskHere puts q on a terminal that is not attached to its session, in the same popup with the same guard. open is asked
// each second whether the question still waits. Ctrl-C leaves it open.
func AskHere(tty *os.File, q attach.Question, guard time.Duration, open func() bool) (yes bool, err error) {
	p := &popup{q: q, since: time.Now(), guard: guard}
	asked := time.Now()
	err = onScreen(tty, func(cols, rows int) ([]string, error) {
		b := p.box(cols, rows, time.Now())
		if b == nil {
			return nil, ErrTooSmall
		}
		return b, nil
	}, false, func(b []byte, now time.Time) (done bool) {
		done, yes = p.feed(b, now)
		return done
	}, func(now time.Time) (bool, error) {
		if answered, y := p.settled(now); answered {
			yes = y
			return true, nil
		}
		if now.Sub(asked) >= time.Second {
			if asked = now; !open() {
				return true, ErrNoAnswer
			}
		}
		return false, nil
	})
	return yes && err == nil, err
}

// onScreen draws at the bottom of a terminal that no session uses, and gives feed what is typed, until feed or tick, which
// is called 20 times a second, says that it is done. Ctrl-C ends it with ErrNoAnswer. wheel says whether the box has a use for the wheel of the mouse. Nothing reads the terminal afterwards.
func onScreen(tty *os.File, draw func(cols, rows int) ([]string, error), wheel bool, feed func(b []byte, now time.Time) (done bool), tick func(now time.Time) (done bool, err error)) error {
	fd := int(tty.Fd())
	old, err := pty.MakeRaw(fd)
	if err != nil {
		return err
	}
	defer pty.Restore(fd, old)
	tty.WriteString("\x1b[?1049h\x1b[?2004h\x1b[?25l" + mouseOn)
	defer tty.WriteString(term.MouseReset + "\x1b[?25h\x1b[?2004l\x1b[?1049l")
	end := make(chan os.Signal, 1) // without this the terminal would stay raw
	signal.Notify(end, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(end)
	filter := term.NewInputFilter(term.NoLeader)
	filter.Capture(true)
	buf := make([]byte, 1024)
	drawn := ""
	var m mouse
	wasCols, wasRows := 0, 0
	for {
		cols, rows, err := pty.GetSize(fd)
		if err != nil {
			return err
		}
		b, err := draw(cols, rows)
		if err != nil {
			return err
		}
		b = m.take(b)
		if cols != wasCols || rows != wasRows {
			m.down, wasCols, wasRows = nil, cols, rows
		}
		if d := "\x1b[2J\x1b[H" + strings.Repeat("\r\n", max(rows-len(b), 0)) + strings.Join(b, "\r\n"); d != drawn {
			tty.WriteString(d)
			drawn = d
		}
		select {
		case <-end:
			return ErrNoAnswer
		default:
		}
		var evs []term.Event
		ready := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if n, err := unix.Poll(ready, 50); err != nil && err != unix.EINTR {
			return err
		} else if n > 0 {
			n, err := tty.Read(buf)
			if err != nil || n == 0 {
				return ErrNoAnswer
			}
			evs = filter.Write(buf[:n])
		} else { // nothing followed for 50 ms: a lone Escape is one
			evs = filter.Flush()
		}
		now := time.Now()
		for _, e := range evs {
			done := false
			m.keys(e.Data, rows, wheel, func(k []byte) bool {
				if bytes.IndexByte(k, 0x03) >= 0 {
					done, err = true, ErrNoAnswer
				} else if done = feed(k, now); !done {
					var b []string
					if b, err = draw(cols, rows); err == nil {
						m.take(b)
					}
				}
				return done || err != nil
			})
			if done || err != nil {
				return err
			}
		}
		if done, err := tick(now); done {
			return err
		}
	}
}
