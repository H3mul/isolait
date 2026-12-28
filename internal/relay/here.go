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

// AskHere puts q on a terminal that is not attached to its session, in the same popup with the same guard. open is asked
// each second whether the question still waits. Ctrl-C leaves it open.
func AskHere(tty *os.File, q attach.Question, guard time.Duration, open func() bool) (yes bool, err error) {
	p := &popup{q: q, since: time.Now(), guard: guard}
	asked := time.Now()
	err = onScreen(tty, func(cols, rows int) ([]string, error) {
		b := p.box(cols, rows, time.Now())
		if b == nil {
			return nil, errors.New("this terminal is too small for the question")
		}
		return b, nil
	}, func(b []byte, now time.Time) (done bool) {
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
// is called 20 times a second, says that it is done. Ctrl-C ends it with ErrNoAnswer. Nothing reads the terminal afterwards.
func onScreen(tty *os.File, draw func(cols, rows int) ([]string, error), feed func(b []byte, now time.Time) (done bool), tick func(now time.Time) (done bool, err error)) error {
	fd := int(tty.Fd())
	old, err := pty.MakeRaw(fd)
	if err != nil {
		return err
	}
	defer pty.Restore(fd, old)
	tty.WriteString("\x1b[?1049h\x1b[?2004h\x1b[?25l")
	defer tty.WriteString("\x1b[?25h\x1b[?2004l\x1b[?1049l")
	end := make(chan os.Signal, 1) // without this the terminal would stay raw
	signal.Notify(end, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(end)
	filter := term.NewInputFilter(term.NoLeader)
	filter.Capture(true)
	buf := make([]byte, 1024)
	drawn := ""
	for {
		cols, rows, err := pty.GetSize(fd)
		if err != nil {
			return err
		}
		b, err := draw(cols, rows)
		if err != nil {
			return err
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
			if bytes.IndexByte(e.Data, 0x03) >= 0 {
				return ErrNoAnswer
			}
			if feed(e.Data, now) {
				return nil
			}
		}
		if done, err := tick(now); done {
			return err
		}
	}
}
