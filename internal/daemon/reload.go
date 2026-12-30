package daemon

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/ctl"
	"github.com/H3mul/isolait/internal/pty"
	"github.com/H3mul/isolait/internal/session"
)

// Live are the settings that a reload of the config changes in a running session. None of them gives access to anything.
type Live struct {
	Leader      string        `json:"leader"`
	AnswerDelay time.Duration `json:"answer_delay"`
	Clipboard   bool          `json:"clipboard"`
	Status      bool          `json:"agent_status"`
	Requests    bool          `json:"agent_requests"`
}

// Reload gives a running session new settings and returns the old ones. The keeper has to be told too: keeper.Reload.
func Reload(base, id string, l Live) (old Live, err error) {
	b, err := json.Marshal(l)
	if err != nil {
		return old, err
	}
	resp, err := ctl.Call(session.SocketPath(base, id), ctl.Request{Op: "reload", Args: []string{string(b)}})
	if err != nil {
		return old, err
	}
	return old, json.Unmarshal(resp.Data, &old)
}

func (s *sessionState) reload(l Live) (old Live) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old = Live{s.spec.Leader, s.spec.AnswerDelay, !s.spec.NoClipboard, !s.spec.NoTitles, s.spec.Requests}
	s.spec.Leader, s.spec.AnswerDelay, s.spec.NoClipboard, s.spec.NoTitles, s.spec.Requests = l.Leader, l.AnswerDelay, !l.Clipboard, !l.Status, l.Requests
	return old
}

// tellAll sends v to every terminal that is attached, also those of `isolait exec`.
func (t *terminals) tellAll(typ byte, v any) {
	t.mu.Lock()
	var to []*client
	if t.attached != nil {
		to = append(to, t.attached)
	}
	for p := range t.execs {
		to = append(to, p.client)
	}
	t.mu.Unlock()
	for _, c := range to {
		t.sendJSON(c, typ, v)
	}
}

var progRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,32}$`)

// progName is the name of the program that arg0 starts, or "" when it is not a plain one: it can come from the sandbox.
func progName(arg0 string) string {
	name := strings.TrimPrefix(arg0[strings.LastIndexByte(arg0, '/')+1:], "-") // a login shell is "-bash"
	if !progRe.MatchString(name) {
		return ""
	}
	return name
}

// front is the name of the program in the foreground of p's terminal, or "". For the agent itself it is that of the command
// of the session: a script would have the name of its interpreter.
func (t *terminals) front(p *proc) string {
	group, leader, err := pty.Foreground(p.master)
	if err != nil || group <= 0 {
		return ""
	}
	if group == leader {
		return progName(t.typed)
	}
	f, err := os.Open(filepath.Join("/proc", strconv.Itoa(group), "cmdline"))
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 4096))
	arg0, _, whole := strings.Cut(string(b), "\x00")
	if !whole {
		return ""
	}
	return progName(arg0)
}

const lookEvery = time.Second

// follow tells c the name of the program in the foreground of p, until stop is closed. Nobody waits for it: the sandbox can
// make a look at one of its processes take for ever.
func (t *terminals) follow(c *client, p *proc, stop <-chan struct{}) {
	tick := time.NewTicker(lookEvery)
	defer tick.Stop()
	sent, name := "", progName(t.typed)
	for {
		if now := t.front(p); now != "" {
			name = now
		}
		select {
		case <-stop:
			return
		default:
		}
		if name != sent {
			c.send(attach.Frame{Type: attach.Name, Payload: []byte(name)})
			sent = name
		}
		select {
		case <-stop:
			return
		case <-tick.C:
		}
	}
}
