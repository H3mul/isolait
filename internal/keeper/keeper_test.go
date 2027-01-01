package keeper

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/toolwire"
)

func TestRefused(t *testing.T) {
	gh, kube := []string{"auth", "alias", "config"}, []string{"config", "proxy", "--kubeconfig"}
	for _, c := range []struct {
		list []string
		args string
		want string
		deep bool
	}{
		{gh, "auth token", "auth", false},
		{gh, "-R o/r auth token", "auth", false},
		{gh, "--repo=o/r auth token", "auth", false},
		{gh, "-- auth token", "auth", false},
		{gh, "issue list --label config", "", false},
		{gh, "pr create --title auth", "", false},
		{gh, "", "", false},
		{kube, "-n x config view --raw", "config", false},
		{kube, "-v 3 -n x config view", "config", false},
		{kube, "get pods --kubeconfig=x", "--kubeconfig", false},
		{kube, "get pods --kubeconfig x", "--kubeconfig", false},
		{kube, "exec pod -- app --kubeconfig=x", "", false},
		{kube, "get configmaps", "", false},
		{gh, "pr view auth", "", false},
		{gh, "-- auth", "auth", true},
		{gh, "jira auth status", "auth", true},
		{gh, "--x y auth", "auth", true},
		{gh, "issue list --label config", "config", true},
		{gh, "issue list -- x config", "config", true},
		{gh, "issue list --author authors", "", true},
	} {
		if got := refused(c.list, strings.Fields(c.args), c.deep); got != c.want {
			t.Errorf("%q: %q, want %q", c.args, got, c.want)
		}
	}
}

// fake is a host with a clock that the test moves.
type fake struct {
	mu        sync.Mutex
	clock     time.Time
	questions chan string // one for each question that is shown
	replies   chan answer
	secrets   int
	opened    []*fakeBox
	standIns  map[string]bool
	undone    int
	like      daemon.ToolBase
	logged    []entry
	fail      error
	early     bool            // yes comes before anybody can have read the question
	do        toolwire.Result // what a granted request gives
	wish      ToolWish        // what a request for a tool finds
	tried     error
	writeErr  error
	written   []string
	missing   []string // hosts that the tool's network refused
	hows      []string // what the questions say about how long
	changes   int
	asked     []attach.Question
	looked    func() // runs once, after the next look at the session
}

type fakeBox struct {
	f      *fake
	env    []string
	closed chan struct{}
	block  chan struct{} // when set, commands run until it closes
	dead   atomic.Bool
}

func (b *fakeBox) run(_ toolwire.Request, _ []*os.File, _ <-chan os.Signal, stop <-chan struct{}) (toolwire.Result, error) {
	if b.block != nil {
		select {
		case <-b.block:
		case <-stop:
			return toolwire.Result{}, errors.New("closed")
		}
	}
	return toolwire.Result{Code: 7}, nil
}
func (b *fakeBox) close()      { close(b.closed) }
func (b *fakeBox) alive() bool { return !b.dead.Load() }

func (f *fake) now() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.clock }
func (f *fake) pass(d time.Duration) {
	f.mu.Lock()
	f.clock = f.clock.Add(d)
	f.mu.Unlock()
}
func (f *fake) ask(ctx context.Context, q attach.Question) answer {
	f.mu.Lock()
	f.hows = append(f.hows, strings.Join(q.Ends, "\n"))
	f.asked = append(f.asked, q)
	f.mu.Unlock()
	f.questions <- strings.Join(append([]string{q.Title}, q.Lines...), "\n")
	select {
	case a := <-f.replies:
		if a == yes && !f.early {
			f.pass(attach.AskGuard)
		}
		return a
	case <-ctx.Done():
		return unanswered
	}
}
func (f *fake) secret(config.SecretTool) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.secrets++
	return []string{"T=made-up-secret"}, f.fail
}
func (f *fake) workspaces() (daemon.ToolBase, error) {
	f.mu.Lock()
	like, looked := f.like, f.looked
	f.looked = nil
	f.mu.Unlock()
	if looked != nil {
		looked()
	}
	return like, nil
}
func (f *fake) open(_ config.SecretTool, env []string, _ daemon.ToolBase) (box, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := &fakeBox{f: f, env: env, closed: make(chan struct{})}
	if len(f.opened) == 0 {
		b.block = f.block()
	}
	f.opened = append(f.opened, b)
	return b, nil
}

var blockFirst chan struct{}

func (f *fake) block() chan struct{} { return blockFirst }

func (f *fake) direct(config.SecretTool, []string) (func(), error) {
	return func() { f.undone++ }, nil
}
func (f *fake) standIn(n string) error { f.mu.Lock(); f.standIns[n] = true; f.mu.Unlock(); return nil }
func (f *fake) noStandIn(n string)     { f.mu.Lock(); delete(f.standIns, n); f.mu.Unlock() }
func (f *fake) log(e entry)            { f.mu.Lock(); f.logged = append(f.logged, e); f.mu.Unlock() }

func (f *fake) look(a toolwire.Ask, _ string) (*change, toolwire.Result) {
	kind, target := a.Kind, a.Target
	if kind == "tool" {
		w := f.wish
		w.Tool.Name = target
		return &change{name: "tool " + target + strings.Join(a.Settings, " "), fix: "allow tool " + target, title: "allow tool " + target, tool: &w,
			free: w.Draft == nil && w.How != config.ToolAsk && w.How != config.ToolDirect}, toolwire.Result{}
	}
	if kind != "port" && kind != "egress" {
		return nil, toolwire.Refused(1, "type it")
	}
	return &change{name: kind + " " + target, fix: "allow " + kind + " " + target, saved: []string{"+ it"},
		do: func() toolwire.Result { return f.do }}, toolwire.Result{}
}
func (f *fake) changed()                     { f.changes++ }
func (f *fake) resumable() bool              { return true }
func (f *fake) savedIn() string              { return "" }
func (f *fake) known() (names, off []string) { return []string{"gh"}, []string{"kubectl"} }
func (f *fake) try(config.SecretTool) error  { return f.tried }
func (f *fake) write(d *config.ToolDraft) error {
	f.written = append(f.written, d.File)
	return f.writeErr
}
func (b *fakeBox) refusedHosts(time.Time) []string { return b.f.missing }

func setup(t *testing.T, how string) (*Keeper, *fake, config.SecretTool) {
	t.Helper()
	blockFirst = nil
	f := &fake{clock: time.Unix(1e9, 0), questions: make(chan string, 50), replies: make(chan answer, 50), standIns: map[string]bool{}}
	k := newKeeper(f)
	def := config.SecretTool{Name: "gh", Refuse: []string{"auth"}, Idle: 15 * time.Minute, Max: 8 * time.Hour, Answer: 5 * time.Second}
	if _, err := k.set(def, how); err != nil {
		t.Fatal(err)
	}
	return k, f, def
}

func use(k *Keeper, tool string, args ...string) toolwire.Result {
	return k.command(toolwire.Request{Tool: tool, Args: args}, nil, nil, make(chan struct{}))
}

func gone(t *testing.T, b *fakeBox, what string) {
	t.Helper()
	select {
	case <-b.closed:
	case <-time.After(5 * time.Second):
		t.Errorf("the tool's sandbox lives on after %s", what)
	}
}

func TestYesHoldsUntilIdleOrTheEnd(t *testing.T) {
	k, f, _ := setup(t, config.ToolAsk)
	f.replies <- yes
	if r := use(k, "gh", "pr", "list"); r.Code != 7 {
		t.Fatalf("after a yes: %+v", r)
	}
	if q := <-f.questions; !strings.Contains(q, "gh pr list") {
		t.Errorf("the question does not show the command: %q", q)
	}
	f.pass(14 * time.Minute)
	use(k, "gh", "x")
	if len(f.questions) != 0 || f.secrets != 1 || len(f.opened) != 1 {
		t.Errorf("asked again within the time: %d questions, %d secrets", len(f.questions), f.secrets)
	}
	f.pass(15 * time.Minute)
	k.expire()
	gone(t, f.opened[0], "the idle time")
	if k.tools["gh"].env != nil {
		t.Error("the secret is still in memory")
	}
	f.replies <- yes
	use(k, "gh", "x")
	if len(f.questions) != 1 || f.secrets != 2 {
		t.Error("no new question after the idle time")
	}
	<-f.questions
	for range 40 { // always in use, and still over after the maximum
		f.pass(14 * time.Minute)
		if len(f.questions) > 0 {
			break
		}
		f.replies <- yes
		use(k, "gh", "x")
	}
	if len(f.questions) == 0 {
		t.Error("no new question after the maximum time")
	}
}

func TestNoAndNobody(t *testing.T) {
	k, f, def := setup(t, config.ToolAsk)
	def.Answer = 20 * time.Millisecond
	k.set(def, config.ToolAsk)
	if r := use(k, "gh", "x"); r.Code != statusAway || !strings.Contains(r.Text, "did not answer") {
		t.Fatalf("nobody there: %+v", r)
	}
	start := time.Now()
	if r := use(k, "gh", "x"); r.Code != statusAway || len(f.questions) != 2 || time.Since(start) > time.Second {
		t.Errorf("no second question after nobody answered: %+v", r)
	}
	f.pass(awayPause)
	f.replies <- no
	if r := use(k, "gh", "x"); r.Code != statusRefused || !strings.Contains(r.Text, "refused") {
		t.Errorf("after a no: %+v", r)
	}
	f.pass(24 * time.Hour)
	for range 3 {
		<-f.questions
	}
	if r := use(k, "gh", "x"); r.Code != statusRefused || len(f.questions) != 0 {
		t.Errorf("asked again after a no: %+v", r)
	}
	if len(f.opened) != 0 || f.secrets != 0 {
		t.Error("the secret was fetched without a yes")
	}
	if err := k.approve("gh", true); err != nil {
		t.Fatal(err)
	}
	if r := use(k, "gh", "x"); r.Code != 7 || len(f.questions) != 0 {
		t.Errorf("after approve: %+v", r)
	}
	k.approve("gh", false)
	gone(t, f.opened[0], "approve --no")
	if err := k.approve("nope", true); err == nil {
		t.Error("approved a tool that is not allowed")
	}
}

func TestWaitingCommandsShareOneQuestionAndToolsTakeTurns(t *testing.T) {
	k, f, def := setup(t, config.ToolAsk)
	def.Name = "ssh"
	k.set(def, config.ToolAsk)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if r := use(k, "gh", "x"); r.Code != 7 {
				t.Errorf("gh: %+v", r)
			}
		})
	}
	<-f.questions
	wg.Go(func() {
		if r := use(k, "ssh", "x"); r.Code != statusRefused {
			t.Errorf("ssh: %+v", r)
		}
	})
	time.Sleep(100 * time.Millisecond)
	if len(f.questions) != 0 {
		t.Error("a second question while one is open")
	}
	f.replies <- yes
	if q := <-f.questions; !strings.Contains(q, "ssh") {
		t.Errorf("the second tool's question: %q", q)
	}
	if err := k.approve("ssh", false); err != nil { // the other way to answer
		t.Fatal(err)
	}
	wg.Wait()
	if f.secrets != 1 || len(f.opened) != 1 {
		t.Errorf("%d secrets, %d sandboxes for one tool", f.secrets, len(f.opened))
	}
}

func TestTreatments(t *testing.T) {
	blockFirst = make(chan struct{})
	b := blockFirst
	k, f, def := setup(t, config.ToolNoAsk)
	blockFirst = b
	done := make(chan toolwire.Result)
	go func() { done <- use(k, "gh", "watch") }()
	for i := 0; i < 500 && k.runsOf("gh") == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if notes, err := k.set(def, config.ToolDirect); err != nil || len(notes) != 0 {
		t.Fatal(notes, err)
	}
	if r := <-done; r.Code != statusRefused {
		t.Errorf("a running command goes on after a change: %+v", r)
	}
	if len(f.opened) > 0 {
		gone(t, f.opened[0], "a change of the treatment")
	}
	if len(f.questions) != 0 {
		t.Error("no-ask asked")
	}
	if r := use(k, "gh", "x"); r.Code != statusRefused {
		t.Errorf("the stand-in works beside direct: %+v", r)
	}
	notes, err := k.set(def, config.ToolAsk)
	if err != nil || f.undone != 1 || len(notes) != 1 || !strings.Contains(notes[0], "may have kept it") {
		t.Errorf("leaving direct: %v %v", notes, err)
	}
	if s := k.status().Tools; len(s) != 1 || s[0].How != config.ToolAsk || s[0].State != "locked" {
		t.Errorf("status: %+v", s)
	}
	k.set(def, config.ToolOff)
	if len(k.status().Tools) != 0 || len(f.standIns) != 0 {
		t.Error("off left something")
	}
	if r := use(k, "gh", "x"); r.Code != statusRefused {
		t.Errorf("off: %+v", r)
	}
}

// A command that has its permission ends when the tool is taken away before it starts, and opens no sandbox.
func TestDenyBetweenPermissionAndStart(t *testing.T) {
	k, f, def := setup(t, config.ToolNoAsk)
	tl, stop, refusal := k.permit("gh", "gh x", nil)
	if refusal != nil {
		t.Fatal(refusal)
	}
	k.set(def, config.ToolOff)
	if _, err := k.boxFor(tl, stop); err == nil || f.secrets != 0 || len(f.opened) != 0 {
		t.Errorf("%v, %d secrets, %d sandboxes", err, f.secrets, len(f.opened))
	}
}

// The SSH agent is out of reach after `direct`, also over a connection that was open.
func TestRelayStopEndsOpenConnections(t *testing.T) {
	dir := t.TempDir()
	l, err := net.Listen("unix", dir+"/real")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, _ := l.Accept()
		io.Copy(c, c)
	}()
	stop, err := relay(dir+"/agent", dir+"/real")
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("unix", dir+"/agent")
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1)
	c.Write([]byte("x"))
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	stop()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("x"))
	if _, err := io.ReadFull(c, b); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the open connection lives on: %v", err)
	}
}

// A store that says no leaves the tool as it was.
func TestFailedChangeKeepsTheTool(t *testing.T) {
	k, f, def := setup(t, config.ToolNoAsk)
	f.fail = errors.New("locked")
	if _, err := k.set(def, config.ToolDirect); err == nil {
		t.Fatal("no error")
	}
	f.fail = nil
	if r := use(k, "gh", "x"); r.Code != 7 {
		t.Errorf("the tool is gone: %+v", r)
	}
}

func (k *Keeper) runsOf(n string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	if t := k.tools[n]; t != nil && t.box != nil {
		return t.box.runs
	}
	return 0
}

func TestNewDirectoryMakesANewSandbox(t *testing.T) {
	k, f, _ := setup(t, config.ToolNoAsk)
	use(k, "gh", "x")
	f.mu.Lock()
	f.like.Workspaces = []daemon.Workspace{{Name: "other"}}
	f.mu.Unlock()
	use(k, "gh", "x")
	if len(f.opened) != 2 || f.secrets != 1 {
		t.Fatalf("%d sandboxes, %d secrets", len(f.opened), f.secrets)
	}
	gone(t, f.opened[0], "a change of the directories")
	k.end()
	gone(t, f.opened[1], "the end of the session")
	if r := use(k, "gh", "x"); r.Code != statusRefused {
		t.Errorf("after the end: %+v", r)
	}
}

func TestRefusedWordsAndTheLog(t *testing.T) {
	k, f, _ := setup(t, config.ToolNoAsk)
	if r := use(k, "gh", "auth", "token"); r.Code != statusRefused || f.secrets != 0 {
		t.Errorf("auth: %+v", r)
	}
	use(k, "gh", "api", "-H", "x: made-up-secret", "a\x1b[2Jb\nc")
	line := string(f.logged[1].line())
	if strings.Contains(line, "made-up-secret") || !strings.Contains(line, "***") || strings.Contains(line, `\u001b`) || strings.Count(line, "\n") != 1 {
		t.Errorf("log: %s", line)
	}
	if f.logged[0].Decision != "refused" || f.logged[1].Decision != "run" || f.logged[1].Exit != 7 {
		t.Errorf("log: %+v", f.logged)
	}
	f.fail = errors.New("store says made-up things")
	k2, f2, _ := setup(t, config.ToolNoAsk)
	f2.fail = f.fail
	if r := use(k2, "gh", "x"); r.Code != 1 || strings.Contains(r.Text, "store") || k2.status().Tools[0].Last != f.fail.Error() {
		t.Errorf("a failed secret: %+v %+v", r, k2.status())
	}
}

// docker-tool 2.2: one engine for commands that come together, another after it died, and the agent is told so once.
func TestEngineThatEnds(t *testing.T) {
	k, f, _ := setup(t, config.ToolNoAsk)
	def := config.SecretTool{Name: "docker", Engine: config.DockerPerSession, Answer: 5 * time.Second}
	if _, err := k.set(def, config.ToolDirect); err == nil || k.tools["docker"] != nil {
		t.Errorf("docker was allowed directly: %v", err)
	}
	f.tried = errors.New("runsc is missing")
	if _, err := k.set(def, config.ToolNoAsk); err == nil || !strings.Contains(err.Error(), "runsc") || k.tools["docker"] != nil {
		t.Errorf("allowed without its programs: %v", err)
	}
	f.tried = nil
	if _, err := k.set(def, config.ToolNoAsk); err != nil {
		t.Fatal(err)
	}
	if len(f.opened) != 0 {
		t.Error("an engine without a command")
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if r := use(k, "docker", "ps"); r.Code != 7 || r.Text != "" {
				t.Errorf("first commands: %+v", r)
			}
		})
	}
	wg.Wait()
	if len(f.opened) != 1 {
		t.Fatalf("%d engines for ten first commands", len(f.opened))
	}
	f.opened[0].dead.Store(true)
	for range 10 {
		wg.Go(func() { use(k, "docker", "ps") })
	}
	wg.Wait()
	gone(t, f.opened[0], "its engine ended")
	if len(f.opened) != 2 {
		t.Fatalf("%d engines after one died", len(f.opened))
	}
	f.opened[1].dead.Store(true)
	if r := use(k, "docker", "ps"); r.Code != 7 || !strings.Contains(r.Text, "new container engine") {
		t.Errorf("not told about the new engine: %+v", r)
	}
	if r := use(k, "docker", "ps"); r.Text != "" || len(f.opened) != 3 {
		t.Errorf("told again: %+v, %d engines", r, len(f.opened))
	}
	k.set(def, config.ToolOff) // also after the tool was off
	k.set(def, config.ToolNoAsk)
	if r := use(k, "docker", "ps"); !strings.Contains(r.Text, "new container engine") {
		t.Errorf("after off: %+v", r)
	}
	if len(k.left) != 0 {
		t.Errorf("%d sandboxes are still counted", len(k.left))
	}
}

// docker-tool 2.6: the user is told each time that the engine of the host is root.
func TestHostEngineWarns(t *testing.T) {
	k, f, _ := setup(t, config.ToolNoAsk)
	k.set(config.SecretTool{Name: "docker", Engine: config.DockerOff, Answer: 5 * time.Second}, config.ToolAsk)
	f.replies <- yes
	if r := use(k, "docker", "ps"); r.Code != 7 || !strings.Contains(f.hows[0], "root on this machine") {
		t.Errorf("%+v, asked %q", r, f.hows)
	}
	for _, s := range k.status().Tools {
		if (s.Name == "docker") != strings.Contains(s.Note, "root on this machine") {
			t.Errorf("status: %+v", s)
		}
	}
	for _, how := range []string{config.ToolAsk, config.ToolAlways, config.ToolNoAsk} {
		if l := strings.Join(useLines(config.SecretTool{Name: "docker", Engine: config.DockerOff}, how, "docker"), "\n"); !strings.Contains(l, "root on this machine") {
			t.Errorf("%s: %s", how, l)
		}
	}
}
