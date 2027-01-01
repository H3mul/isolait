package keeper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/containers"
	"github.com/H3mul/isolait/internal/ctl"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/sandbox"
	"github.com/H3mul/isolait/internal/session"
	"github.com/H3mul/isolait/internal/toolwire"
)

// secretWait is how long the command that prints a secret may take: a store may ask for its password first.
const secretWait = 2 * time.Minute

// Hooks is what the typed commands do, for a change that the agent asked for.
type Hooks struct {
	Home       string                                        // the user's
	Own        []string                                      // isolait's own directories
	Changed    func()                                        // a request was granted
	Saved      func(kind string, targets ...string) []string // how the saved settings would differ with --save
	SavedMount func(config.Mount) []string
	SavedIn    string                                                             // the file of the saved settings
	Throwaway  bool                                                               // the session cannot be resumed
	Mount      func(m config.Mount, same, was string) (daemon.MountInfo, error)   // was: the mode of the mount that changes, or ""
	Tool       func(name string, settings []string, how string) (ToolWish, error) // how it is allowed now, or ""
	Known      func() (names, off []string)                                       // the tools with a definition, and those that the settings turn off
}

// machine is the real host.
type machine struct {
	base, id string
	exe      string
	logFile  string
	workdir  string
	logMu    sync.Mutex
	hooks    Hooks
}

func (m *machine) changed() { m.hooks.Changed() }

func (m *machine) now() time.Time { return time.Now().Round(0) } // the wall clock: a night asleep counts

func (m *machine) secret(t config.SecretTool) ([]string, error) { return Secret(t) }

// Secret runs the commands that print a tool's secrets.
func Secret(t config.SecretTool) ([]string, error) {
	env := []string{}
	for _, v := range slices.Sorted(maps.Keys(t.SecretEnv)) {
		argv := strings.Fields(t.SecretEnv[v])
		ctx, cancel := context.WithTimeout(context.Background(), secretWait)
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.WaitDelay = time.Second
		var out, errs bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errs
		err := cmd.Run()
		cancel()
		if err != nil {
			why, _, _ := strings.Cut(strings.TrimSpace(errs.String()), "\n")
			return nil, fmt.Errorf("the command for %s (%s) failed: %v %s", v, t.SecretEnv[v], err, clean(why, 200))
		}
		val := strings.TrimSuffix(strings.TrimSuffix(out.String(), "\n"), "\r")
		if val == "" {
			return nil, fmt.Errorf("the command for %s (%s) printed nothing", v, t.SecretEnv[v])
		}
		env = append(env, v+"="+val)
	}
	return env, nil
}

func (m *machine) workspaces() (daemon.ToolBase, error) { return daemon.Base(m.base, m.id) }

// toolbox is a tool's sandbox: a session of its own kind, below the agent's session.
type toolbox struct{ base, id string }

func (b toolbox) run(r toolwire.Request, files []*os.File, sig <-chan os.Signal, stop <-chan struct{}) (toolwire.Result, error) {
	return toolwire.Run(daemon.RunPath(b.base, b.id), r, files, sig, stop)
}

func (b toolbox) close() { daemon.Stop(b.base, b.id) }

func (b toolbox) alive() bool { return daemon.Alive(b.base, b.id) == nil }

// engineOf is the container engine for a tool, or nil.
func engineOf(t config.SecretTool, ws []daemon.Workspace) (*daemon.Engine, error) {
	switch t.Engine {
	case "":
		return nil, nil
	case config.DockerOff:
		s, err := containers.HostSocket()
		if err != nil {
			return nil, err
		}
		e := &daemon.Engine{Socket: s, Dirs: map[string]string{}}
		for _, w := range ws {
			e.Dirs[sandbox.Workspaces+"/"+w.Name] = w.Src
		}
		return e, nil
	}
	return &daemon.Engine{Limit: t.Storage}, containers.Missing()
}

func sshAgent(t config.SecretTool) (string, error) {
	if !t.SSHAgent {
		return "", nil
	}
	s := os.Getenv("SSH_AUTH_SOCK")
	if s == "" {
		return "", errors.New("there is no SSH agent: SSH_AUTH_SOCK is not set")
	}
	return s, nil
}

func (m *machine) open(t config.SecretTool, env []string, b daemon.ToolBase) (box, error) {
	agent, err := sshAgent(t)
	if err != nil {
		return nil, err
	}
	eng, err := engineOf(t, b.Workspaces)
	if err != nil {
		return nil, err
	}
	if len(b.Workspaces) == 0 {
		return nil, errors.New("the session has no directory")
	}
	base := filepath.Join(session.Dir(m.base, m.id), "t")
	id, err := session.Create(base, t.Name[:min(len(t.Name), 8)]) // short: socket paths are limited
	if err != nil {
		return nil, err
	}
	s, ws := b.Spec, b.Workspaces[0]
	s.ID, s.RuntimeBase, s.Profile, s.ProfileSource, s.Ephemeral, s.Detached = id, base, t.Name, "secret tool", true, true
	s.Workdir, s.Name, s.RO, s.Hold = ws.Src, ws.Name, ws.RO, ws.Hold
	s.Agent, s.HostPath, s.AllowUserns, s.NoAgentNotes, s.InheritPath = []string{t.Name}, os.Getenv("PATH"), false, true, false
	s.HostEnv, s.Requests = nil, false
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "LANG=") || strings.HasPrefix(kv, "LC_") || strings.HasPrefix(kv, "COLORTERM=") {
			s.HostEnv = append(s.HostEnv, kv)
		}
	}
	s.Egress = config.EgressConfig{Level: "tool", LevelFrom: "secret tool", Names: t.Hosts, Allow: t.Allow, WildcardsOK: s.Egress.WildcardsOK}
	s.Toolbox = &daemon.Toolbox{Env: env, Files: t.Files, SSHAgent: agent, Keeper: daemon.KeeperPath(m.base, m.id), Engine: eng}
	if err := daemon.Launch(s, m.exe); err != nil {
		session.Remove(base, id)
		return nil, err
	}
	for _, w := range b.Workspaces[1:] {
		if _, err := daemon.AddMount(base, id, w.Src, w.Name, w.RO, w.Hold); err != nil {
			daemon.Stop(base, id)
			return nil, err
		}
	}
	if eng != nil {
		if err := daemon.Alive(base, id); err != nil {
			daemon.Stop(base, id)
			return nil, err
		}
	}
	return toolbox{base, id}, nil
}

func (m *machine) standInDir() string { return daemon.StandInDir(m.base, m.id) }

func (m *machine) standIn(name string) error {
	return profile.WriteAtomic(filepath.Join(m.standInDir(), name), []byte("#!/bin/sh\nexec "+sandbox.InitPath+" _tool "+name+" \"$@\"\n"), 0o755)
}

func (m *machine) noStandIn(name string) { os.Remove(filepath.Join(m.standInDir(), name)) }

// direct puts the secret into the agent's sandbox, with a start script that hands it to the real tool: the variables of
// an agent that already runs cannot be changed. The tool's hosts are opened for the whole sandbox.
func (m *machine) direct(t config.SecretTool, env []string) (undo func(), err error) {
	agent, err := sshAgent(t)
	if err != nil {
		return nil, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	dir, inside := filepath.Join(m.standInDir(), "."+t.Name), sandbox.StandInDir+"/."+t.Name
	var opened []string
	closeAgent := func() {}
	undo = func() {
		closeAgent()
		os.RemoveAll(dir)
		for _, h := range opened {
			daemon.EgressChange(m.base, m.id, "revoke", "host:"+h)
		}
	}
	defer func() {
		if err != nil {
			undo()
			undo = nil
		}
	}()
	for _, d := range []string{dir, dir + "/env", dir + "/home"} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return nil, err
		}
	}
	script := "#!/bin/sh\n"
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if err := os.WriteFile(dir+"/env/"+k, []byte(v), 0o600); err != nil {
			return nil, err
		}
		script += fmt.Sprintf("%s=\"$(cat %s/env/%s)\"\nexport %s\n", k, inside, k, k)
	}
	for _, f := range t.Files {
		if err := daemon.CopySecret(filepath.Join(home, f), filepath.Join(dir, "home", f)); err != nil {
			return nil, err
		}
	}
	if len(t.Files) > 0 {
		script += "HOME=" + inside + "/home\nexport HOME\n"
	}
	if agent != "" {
		stop, err := relay(dir+"/agent", agent)
		if err != nil {
			return nil, err
		}
		closeAgent = stop
		script += "SSH_AUTH_SOCK=" + inside + "/agent\nexport SSH_AUTH_SOCK\n"
	}
	prog, err := exec.LookPath(t.Name)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(sandbox.SystemDirs, func(d string) bool { return strings.HasPrefix(prog, d+"/") && !strings.HasPrefix(prog, "/usr/local/") }) {
		// ponytail: a copy of the one file; a tool that needs files beside it must be installed in /usr
		b, err := os.ReadFile(prog)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(dir+"/prog", b, 0o700); err != nil {
			return nil, err
		}
		prog = inside + "/prog"
	}
	for _, h := range append(slices.Clone(t.Hosts), t.Allow...) {
		if _, err := daemon.EgressChange(m.base, m.id, "lend", "host:"+h); err != nil {
			return nil, err
		}
		opened = append(opened, h)
	}
	script += "exec '" + strings.ReplaceAll(prog, "'", `'\''`) + "' \"$@\"\n"
	return undo, profile.WriteAtomic(filepath.Join(m.standInDir(), t.Name), []byte(script), 0o755)
}

// relay makes a socket at path that leads to the socket at to. stop also ends the connections that are open.
func relay(path, to string) (stop func(), err error) {
	l, err := ctl.ListenUnix(path)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	open, stopped := map[net.Conn]bool{}, false
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				d, err := net.Dial("unix", to)
				if err != nil {
					return
				}
				defer d.Close()
				mu.Lock()
				if stopped {
					mu.Unlock()
					return
				}
				open[d] = true
				mu.Unlock()
				defer func() { mu.Lock(); delete(open, d); mu.Unlock() }()
				go func() { io.Copy(d, c); d.Close() }()
				io.Copy(c, d)
			}()
		}
	}()
	return func() {
		l.Close()
		mu.Lock()
		defer mu.Unlock()
		stopped = true
		for d := range open {
			d.Close()
		}
	}, nil
}

const (
	maxLogged = 50       // arguments of one command in the log
	maxLog    = 10 << 20 // the log starts anew at this size; the one before is kept as tools.log.1
)

// entry is one line of the log.
type entry struct {
	Time     string   `json:"time"`
	Session  string   `json:"session"`
	Project  string   `json:"project"`
	Tool     string   `json:"tool"`
	Args     []string `json:"args"`
	Decision string   `json:"decision"` // run, refused, no permission, failed or ended; see request for the tool "request"
	Exit     int      `json:"exit"`

	secrets []string // K=V: values that must not be written, should the agent have got hold of one
}

func (e entry) line() []byte {
	args := make([]string, len(e.Args))
	for i, a := range e.Args {
		for _, kv := range e.secrets {
			if _, v, _ := strings.Cut(kv, "="); v != "" {
				a = strings.ReplaceAll(a, v, "***")
			}
		}
		args[i] = clean(a, 1000)
	}
	e.Args = args
	if n := len(args); n > maxLogged {
		e.Args = append(args[:maxLogged:maxLogged], fmt.Sprintf("… %d more", n-maxLogged))
	}
	b, _ := json.Marshal(e)
	return append(b, '\n')
}

func (m *machine) log(e entry) {
	e.Time, e.Session, e.Project = time.Now().UTC().Format(time.RFC3339), m.id, m.workdir
	m.logMu.Lock()
	defer m.logMu.Unlock()
	if fi, err := os.Stat(m.logFile); err == nil && fi.Size() > maxLog {
		os.Rename(m.logFile, m.logFile+".1")
	}
	f, err := os.OpenFile(m.logFile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err == nil {
		_, err = f.Write(e.line())
		f.Close()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "the log of secret tools could not be written: %v\n", err)
	}
}

// LogResume notes that a session goes on under its old name.
func LogResume(stateDir, id, workdir string) {
	(&machine{id: id, workdir: workdir, logFile: LogPath(stateDir)}).log(entry{Tool: "session", Decision: "resumed"})
}

// LogPath is where the commands of all sessions are logged.
func LogPath(stateDir string) string { return filepath.Join(stateDir, "tools.log") }

// Main is the keeper process of the session id. It ends with the session. It calls changed when the user granted a request.
func Main(base, id, stateDir, exe string, hooks Hooks) error {
	st, err := daemon.Query(base, id)
	if err != nil {
		return err
	}
	m := &machine{base: base, id: id, exe: exe, logFile: LogPath(stateDir), workdir: st.Workdir, hooks: hooks}
	srv, err := ctl.Listen(daemon.KeeperPath(base, id))
	if err != nil {
		return err
	}
	defer srv.Close()
	left, err := os.ReadDir(m.standInDir()) // what a keeper that was killed left behind, a secret among it
	if err != nil {
		return err
	}
	for _, f := range left {
		if err := os.RemoveAll(filepath.Join(m.standInDir(), f.Name())); err != nil {
			return err
		}
	}
	for _, h := range st.Egress.Lent {
		if _, err := daemon.EgressChange(base, id, "revoke", "host:"+h); err != nil {
			return err
		}
	}
	l, err := toolwire.Listen(filepath.Join(m.standInDir(), ".sock"))
	if err != nil {
		return err
	}
	defer l.Close()
	k := newKeeper(m)
	k.reload(st)
	go toolwire.Serve(l, k.serve)
	done := make(chan struct{})
	var once sync.Once
	go srv.Serve(func(r ctl.Request) (any, error) {
		switch {
		case r.Op == "ping":
			return "pong", nil
		case r.Op == "status":
			return k.status(), nil
		case r.Op == "set" && len(r.Args) >= 3: // args: the treatment, the tool's definition, how long, the caller's environment
			var t config.SecretTool
			for _, kv := range r.Args[3:] { // the SSH agent and the keyring may be known only where the user typed this
				v, val, _ := strings.Cut(kv, "=")
				os.Setenv(v, val)
			}
			if err := json.Unmarshal([]byte(r.Args[1]), &t); err != nil {
				return nil, err
			}
			d, err := time.ParseDuration(r.Args[2])
			if err != nil {
				return nil, err
			}
			return k.allowFor(t, r.Args[0], d, -1)
		case r.Op == "approve" && len(r.Args) == 2: // args: the tool, yes or no
			return "ok", k.approve(r.Args[0], r.Args[1] == "yes")
		case r.Op == "reload":
			st, err := daemon.Query(base, id)
			if err == nil {
				k.reload(st)
			}
			return "ok", err
		case r.Op == "leave":
			return k.leave(), nil
		case r.Op == "stop":
			k.end()
			once.Do(func() { time.AfterFunc(100*time.Millisecond, func() { close(done) }) }) // after the answer is out
			return "stopped", nil
		}
		return nil, fmt.Errorf("unknown operation %q", r.Op)
	})
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for missed := 0; missed < 3; {
		select {
		case <-done:
			return nil
		case <-tick.C:
			k.expire()
			if _, err := ctl.Call(session.SocketPath(base, id), ctl.Request{Op: "ping"}); err != nil {
				missed++
			} else {
				missed = 0
			}
		}
	}
	k.end()
	return nil
}

// reload takes the settings of the session, for the next request and the next question.
func (k *Keeper) reload(st daemon.Status) {
	k.asks.Store(st.RequestsWanted)
	k.delay.Store(int64(st.AnswerDelay))
}

// Reload has the keeper take the settings that the session has now. One is started when the agent may ask and there is none.
func Reload(base, id, exe string, asks bool) error {
	path := daemon.KeeperPath(base, id)
	_, err := ctl.Call(path, ctl.Request{Op: "reload"})
	if err == nil {
		return nil
	}
	if _, gone := ctl.Call(path, ctl.Request{Op: "ping"}); gone == nil { // it is there and does not know this
		return err
	}
	if !asks {
		return nil
	}
	return Start(base, id, exe)
}

// Start makes sure that the session has a keeper. It has the caller's environment, until Set brings another.
func Start(base, id, exe string) error {
	path := daemon.KeeperPath(base, id)
	up := func() bool { _, err := ctl.Call(path, ctl.Request{Op: "ping"}); return err == nil }
	if up() {
		return nil
	}
	logf, err := os.OpenFile(filepath.Join(session.Dir(base, id), "keeper.log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	cmd := exec.Command(exe, "_tools", id)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	for range 100 {
		if up() {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("the process that asks you and holds the secret tools did not start; see " + logf.Name())
}

// Set gives a tool a treatment in a running session, for the time d; with 0 there is no limit. The keeper takes over the caller's environment.
func Set(base, id string, t config.SecretTool, how string, d time.Duration) ([]string, error) {
	b, err := json.Marshal(t)
	if err != nil {
		return nil, err
	}
	resp, err := ctl.CallWait(daemon.KeeperPath(base, id), ctl.Request{Op: "set", Args: append([]string{how, string(b), d.String()}, os.Environ()...)}, secretWait+30*time.Second)
	if err != nil {
		return nil, err
	}
	var notes []string
	return notes, json.Unmarshal(resp.Data, &notes)
}

// Approve answers for a tool.
func Approve(base, id, name string, ok bool) error {
	a := "no"
	if ok {
		a = "yes"
	}
	_, err := ctl.Call(daemon.KeeperPath(base, id), ctl.Request{Op: "approve", Args: []string{name, a}})
	return err
}
