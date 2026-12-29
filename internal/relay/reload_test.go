package relay

import (
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/pty"
)

func newRelayWith(t *testing.T, change func(*Options)) *ttyRelay {
	t.Helper()
	master, slave, err := pty.Open()
	if err != nil {
		t.Skipf("no pty here: %v", err)
	}
	pty.SetSize(master, 100, 30)
	r := &ttyRelay{master: master, shown: &syncBuf{}, res: make(chan Result, 1), winch: make(chan os.Signal)}
	go io.Copy(r.shown, master)
	d, c := startDaemon(t, attach.Reply{OK: true})
	r.d = d
	o := Options{Conn: c, Hello: attach.HelloMsg{Mode: attach.ModeAgent, Term: "xterm"}, Leader: 0x1c, In: slave, Out: slave, TTY: slave, ResultHold: 60 * time.Millisecond,
		AskGuard: testGuard, Clipboard: true, Titles: true, Winch: r.winch}
	change(&o)
	ended := make(chan struct{})
	go func() { res, _ := Run(o); r.res <- res; close(ended) }()
	<-d.ready
	r.waitShown(t, "\x1b[?2004h")
	t.Cleanup(func() { d.raw.Close(); <-ended; master.Close(); slave.Close() })
	return r
}

func (r *ttyRelay) set(leader string, clipboard, titles bool) {
	r.d.conn.SendJSON(attach.Settings, attach.SettingsMsg{Leader: leader, Clipboard: clipboard, Titles: titles})
}

func (r *ttyRelay) data(t *testing.T, want string) {
	t.Helper()
	if f := r.d.frame(attach.Data); string(f.Payload) != want {
		t.Errorf("the agent got %q, want %q", f.Payload, want)
	}
}

// settled waits until the relay has worked on every frame so far.
func (r *ttyRelay) settled(t *testing.T, word string) {
	t.Helper()
	r.d.send(word)
	r.waitShown(t, word)
}

// reload-config 1.2
func TestSettingsWhileAttached(t *testing.T) {
	var mu sync.Mutex
	var names []string
	r := newRelayWith(t, func(o *Options) {
		o.Prompt = func(string) string { return "ok" }
		o.Name = func(n string) { mu.Lock(); names = append(names, n); mu.Unlock() }
	})
	name := func(want string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(names) == 0 || names[len(names)-1] != want {
			t.Errorf("names %q, want %q last", names, want)
		}
	}
	r.d.conn.Send(attach.Frame{Type: attach.Name, Payload: []byte("claude")})
	r.d.send("\x1b]2;first\a")
	r.waitShown(t, "\x1b]2;first\a")
	name("claude")

	const keep, back = "\x1b[22;2t", "\x1b[23;2t"
	count := func(s string) int { return strings.Count(r.shown.String(), s) }
	r.type_("k") // the clipboard needs a key
	r.data(t, "k")
	r.set("ctrl-a", false, false)
	r.d.send("\x1b]2;second\a\x1b]52;c;aGk=\a")
	r.settled(t, "one")
	if count("second") > 0 || count("\x1b]52") > 0 || count(back) != 1 || !strings.Contains(r.shown.String(), "\x1b]2;\a"+back) {
		t.Errorf("turned off: %q", r.shown.String())
	}
	name("")
	r.type_("\x1cd") // the old leader is a key
	r.data(t, "\x1cd")

	r.set("ctrl-a", true, true)
	r.settled(t, "two")
	if count(keep) != 2 || !strings.Contains(r.shown.String(), keep+"\x1b]2;second\a") {
		t.Errorf("turned on again: %q", r.shown.String())
	}
	name("claude")
	r.d.send("\x1b]52;c;aGk=\a")
	r.waitShown(t, "\x1b]52;c;aGk=\a")

	// while the prompt is open, a title that is held comes before the end
	r.type_("\x01:")
	r.waitShown(t, "isolait command")
	r.d.send("\x1b]2;third\a")
	r.set("ctrl-b", true, false)
	time.Sleep(50 * time.Millisecond)
	r.type_("\x1b")
	r.waitShown(t, "third")
	eventually(t, "the own title", func() bool { return count(back) == 2 })
	if s := r.shown.String(); strings.LastIndex(s, back) < strings.LastIndex(s, "third") {
		t.Error("the title of the agent stays")
	}
	r.set("ctrl-b", true, true)
	r.settled(t, "three")
	r.set("ctrl-b", true, false)
	r.settled(t, "four")
	r.type_("\x02d")
	if res := <-r.res; !res.Detached {
		t.Errorf("%+v", res)
	}
	r.res <- Result{}
	if count(keep) != 3 || count(back) != 3 {
		t.Errorf("the title was kept %d times and brought back %d times", count(keep), count(back))
	}
	name("")
}

// reload-config 3.3: a question of isolait itself comes after the result of the command; the daemon hears nothing of it.
func TestFollowUp(t *testing.T) {
	type answer struct{ yes, shown bool }
	got := make(chan answer, 1)
	next := make(chan *FollowUp, 1)
	r := newRelayWith(t, func(o *Options) {
		o.FollowUp = next
		o.Prompt = func(string) string {
			next <- &FollowUp{Question: attach.Question{ID: "trust", Title: "isolait trust x"}, Answer: func(yes, shown bool) string {
				got <- answer{yes, shown}
				return "applied-now"
			}}
			return "it follows"
		}
	})
	ask := func(n int) {
		t.Helper()
		r.type_(leader + ":reload-config\r")
		eventually(t, "the question", func() bool { return strings.Count(r.shown.String(), "Esc denies") >= n })
	}
	ask(1)
	r.ask("7") // of the agent: it waits
	r.type_("y")
	if a := <-got; a != (answer{true, true}) {
		t.Errorf("%+v", a)
	}
	r.waitLook(t, "the agent's question", func(l []string) bool { return has(l, "port 3000") && has(l, "Esc denies") })
	r.type_("n")
	if a := r.answer(t); a.ID != "7" || a.Yes {
		t.Errorf("%+v", a)
	}
	r.d.conn.SendJSON(attach.Ask, attach.Question{})
	r.waitShown(t, "applied-now")
	r.waitLook(t, "it closes", func(l []string) bool { return !has(l, "applied-now") })

	r.type_(leader + ":reload-config\r")
	r.waitLook(t, "the second question", func(l []string) bool { return has(l, "Esc denies") })
	r.type_("\x1b")
	if a := <-got; a != (answer{false, true}) {
		t.Errorf("Escape: %+v", a)
	}
	r.noFrame(t, attach.Answer, "the daemon got an answer to a question that is not its own")
	r.waitLook(t, "it closes", func(l []string) bool { return !has(l, "isolait") })

	pty.SetSize(r.master, 100, 4)
	r.winch <- syscall.SIGWINCH
	time.Sleep(100 * time.Millisecond)
	r.type_(leader + ":reload-config\r")
	if a := <-got; a != (answer{false, false}) {
		t.Errorf("no room: %+v", a)
	}
}

// paste-images 1.3: what Paste gives goes to the agent in place of the paste, and only of one that can be a path.
func TestPasteIsPutInPlace(t *testing.T) {
	r := newRelayWith(t, func(o *Options) { o.Paste = func(b []byte) []byte { return []byte("<" + string(b) + ">") } })
	r.d.send("\x1b[?2004h")
	r.settled(t, "ready")
	r.type_("\x1b[200~/tmp/x.png\x1b[201~k")
	got := ""
	for !strings.HasSuffix(got, "k") {
		got += string(r.d.frame(attach.Data).Payload)
	}
	if got != "\x1b[200~</tmp/x.png>\x1b[201~k" {
		t.Errorf("%q", got)
	}
}

// A question of the agent that does not fit does not hide the one behind it.
func TestFollowUpBehindAQuestionThatDoesNotFit(t *testing.T) {
	next := make(chan *FollowUp, 1)
	var r *ttyRelay
	r = newRelayWith(t, func(o *Options) {
		o.FollowUp = next
		o.Prompt = func(string) string {
			r.d.conn.SendJSON(attach.Ask, attach.Question{ID: "9", Title: "big", Lines: make([]string, 40)})
			time.Sleep(50 * time.Millisecond)
			next <- &FollowUp{Question: attach.Question{ID: "trust", Title: "isolait trust y"}, Answer: func(bool, bool) string { return "" }}
			return "it follows"
		}
	})
	r.type_(leader + ":x\r")
	if a := r.answer(t); a.ID != "9" || !a.Unshown {
		t.Errorf("%+v", a)
	}
	r.waitLook(t, "the question behind it", func(l []string) bool { return has(l, "isolait trust y") })
}
