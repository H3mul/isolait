// Package toolwire is how a command of a secret tool travels: from the stand-in in the agent's sandbox to the keeper on
// the host, and from there to the tool's own sandbox. One connection carries one command. The first message has the
// arguments and the three stdio files; after it signals go one way and one result comes back.
package toolwire

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/H3mul/isolait/internal/ctl"
)

// MaxMsg is the largest message; a command with more arguments is refused by name.
const MaxMsg = 128 << 10

// Request asks to run a tool, or asks the user for a change of the session. It can name a tool and never a program.
type Request struct {
	Tool string   `json:"tool,omitempty"`
	Ask  *Ask     `json:"ask,omitempty"`
	Args []string `json:"args"`
	Cwd  string   `json:"cwd"`
	Term string   `json:"term,omitempty"`
}

// Ask names one change of the session that the user may approve: a port, a host, write or mount, and one target.
type Ask struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
	RW     bool   `json:"rw,omitempty"` // mount: writable

	For time.Duration `json:"for,omitempty"` // how long; 0: not said

	Settings []string `json:"settings,omitempty"` // tool: KEY = VALUE each, for its definition; host: further names
}

// Signal is sent after the request.
type Signal struct {
	Signal int `json:"signal"`
}

// Result ends the command. Text is for the person or agent who ran it.
type Result struct {
	Code   int    `json:"code"`
	Signal int    `json:"signal,omitempty"`
	Text   string `json:"text,omitempty"`
}

// Refused is a result without a run.
func Refused(code int, format string, a ...any) Result {
	return Result{Code: code, Text: fmt.Sprintf(format, a...)}
}

// Listen binds path (0600). Messages keep their borders and carry files.
func Listen(path string) (*net.UnixListener, error) {
	os.Remove(path)
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(path, 0o600)
}

// maxConns is how many commands may run or wait at once. More wait before they are accepted, so that the agent cannot use
// up the open files of the server.
const maxConns = 64

// Serve hands each command to h until l closes. The conn given to h answers with Send and is closed afterwards.
func Serve(l *net.UnixListener, h func(c *net.UnixConn, r Request, files []*os.File) Result) {
	slots := make(chan struct{}, maxConns)
	for {
		slots <- struct{}{}
		c, err := l.AcceptUnix()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil { // too many open files, or the other side left
			<-slots
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer c.Close()
			if !ctl.PeerOK(c) {
				return
			}
			c.SetReadDeadline(time.Now().Add(10 * time.Second))
			var r Request
			files, err := Recv(c, &r)
			defer CloseAll(files)
			c.SetReadDeadline(time.Time{})
			if err != nil || len(files) != 3 || (r.Tool == "") == (r.Ask == nil) {
				Send(c, Refused(1, "bad request"))
				return
			}
			Send(c, h(c, r, files))
		}()
	}
}

// Run sends one command to the server at path and waits for its result. Signals from sig are passed on. A connection
// that ends without a result is an error.
func Run(path string, r Request, files []*os.File, sig <-chan os.Signal, stop <-chan struct{}) (Result, error) {
	c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		return Result{}, err
	}
	defer c.Close()
	if err := Send(c, r, files...); err != nil {
		return Result{}, err
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case s := <-sig:
				if n, ok := s.(syscall.Signal); ok {
					Send(c, Signal{int(n)})
				}
			case <-stop:
				c.Close()
				return
			case <-done:
				return
			}
		}
	}()
	var res Result
	fs, err := Recv(c, &res)
	CloseAll(fs)
	return res, err
}

// Signals reads what follows a request until the other side goes away, then closes the returned channel.
func Signals(c *net.UnixConn) <-chan os.Signal {
	ch := make(chan os.Signal, 8)
	go func() {
		defer close(ch)
		for {
			var s Signal
			fs, err := Recv(c, &s)
			CloseAll(fs)
			if err != nil {
				return
			}
			if s.Signal > 0 && s.Signal < 65 {
				select {
				case ch <- syscall.Signal(s.Signal):
				default: // a flood of signals is not worth waiting for
				}
			}
		}
	}()
	return ch
}

// Send writes v as one message with files attached.
func Send(c *net.UnixConn, v any, files ...*os.File) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > MaxMsg {
		return fmt.Errorf("the arguments are longer than %d KiB; pass long text on standard input", MaxMsg>>10)
	}
	var oob []byte
	if len(files) > 0 {
		fds := make([]int, len(files))
		for i, f := range files {
			fds[i] = int(f.Fd())
		}
		oob = syscall.UnixRights(fds...)
	}
	_, _, err = c.WriteMsgUnix(b, oob, nil)
	return err
}

// Recv reads one message into v, with the files that came along.
func Recv(c *net.UnixConn, v any) ([]*os.File, error) {
	buf, oob := make([]byte, MaxMsg+1), make([]byte, syscall.CmsgSpace(3*4))
	n, on, flags, _, err := c.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, err
	}
	var files []*os.File
	if ms, err := syscall.ParseSocketControlMessage(oob[:on]); err == nil {
		for _, m := range ms {
			if fds, err := syscall.ParseUnixRights(&m); err == nil {
				for _, fd := range fds {
					syscall.CloseOnExec(fd)
					files = append(files, os.NewFile(uintptr(fd), "stdio"))
				}
			}
		}
	}
	switch {
	case n == 0:
		return files, net.ErrClosed
	case n > MaxMsg || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0:
		return files, errors.New("message too long")
	}
	return files, json.Unmarshal(buf[:n], v)
}

// CloseAll closes files.
func CloseAll(files []*os.File) {
	for _, f := range files {
		f.Close()
	}
}
