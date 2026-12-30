package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/H3mul/isolait/internal/containers"
	"github.com/H3mul/isolait/internal/ctl"
	"github.com/H3mul/isolait/internal/initshim"
	"github.com/H3mul/isolait/internal/plan"
	"github.com/H3mul/isolait/internal/sandbox"
	"github.com/H3mul/isolait/internal/session"
	"github.com/H3mul/isolait/internal/toolwire"
)

// Toolbox makes a sandbox the home of one secret tool instead of an agent's session. It has an empty home of its own,
// no terminals and nothing running until the keeper sends a command. It is made below the runtime directory of the
// agent's session, so no list of sessions has it.
type Toolbox struct {
	Env      []string // the secret variables; given to the tool's processes only, never on a command line
	Files    []string // files below the user's home that are copied
	SSHAgent string   // the user's SSH agent socket, or ""
	Keeper   string   // the keeper's control socket: the toolbox ends when nobody answers there
	Engine   *Engine  // for `docker`; only the keeper sets it, and no setting of a tool leads here
}

// Engine is the container engine that `docker` in a toolbox uses: one of its own in gVisor, which needs the weaker rules of
// sandbox.Spec.Engine, or that of the host.
type Engine struct {
	Limit  uint64            // bytes that its own engine may store
	Socket string            // the socket of the host's engine; "": one of its own
	Dirs   map[string]string // with Socket: the host's folder for each one below /workspaces
}

func (t *Toolbox) ownEngine() bool { return t != nil && t.Engine != nil && t.Engine.Socket == "" }

// Workspace is a mounted directory with what is needed to mount it again.
type Workspace struct {
	Src, Name string
	RO        bool
	Hold      Hold
}

// ToolBase is what a session tells the keeper, to make a tool's sandbox like it.
type ToolBase struct {
	Spec       Spec // without the host's environment
	Workspaces []Workspace
}

// sshAgentAt is where a tool's sandbox has the SSH agent.
const sshAgentAt = "/isolait/ssh-agent"

// dockerSocketAt is where it has the socket of the host's container engine.
const dockerSocketAt = "/isolait/docker.sock"

// RunPath is where a toolbox takes commands.
func RunPath(base, id string) string { return filepath.Join(session.Dir(base, id), "run.sock") }

// KeeperPath is the control socket of a session's keeper; it exists when the agent may ask or the user allowed a tool.
func KeeperPath(base, id string) string { return filepath.Join(session.Dir(base, id), "keeper.sock") }

// StandInDir is the host side of /isolait/stand-ins.
func StandInDir(base, id string) string { return filepath.Join(session.Dir(base, id), "stand-ins") }

// PastedDir is the host side of /isolait/pasted.
func PastedDir(base, id string) string { return filepath.Join(session.Dir(base, id), "pasted") }

// Base asks a session for what a tool's sandbox needs.
func Base(base, id string) (ToolBase, error) {
	resp, err := ctl.Call(session.SocketPath(base, id), ctl.Request{Op: "tool-base"})
	if err != nil {
		return ToolBase{}, err
	}
	var b ToolBase
	return b, json.Unmarshal(resp.Data, &b)
}

// Alive says whether a toolbox can take commands. The first call starts its container engine, if it has one, and waits for it:
// mount everything before.
func Alive(base, id string) error {
	_, err := ctl.CallWait(session.SocketPath(base, id), ctl.Request{Op: "alive"}, containers.ReadyWait+10*time.Second)
	return err
}

func (t *Toolbox) fillHome(hostHome, home string) error {
	for _, rel := range t.Files {
		if err := CopySecret(filepath.Join(hostHome, rel), filepath.Join(home, rel)); err != nil {
			return err
		}
	}
	return nil
}

// CopySecret copies one file, readable only by the user.
func CopySecret(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if fi, err := in.Stat(); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", src)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func (t *Toolbox) addTo(p *plan.Plan) error {
	if t.SSHAgent != "" {
		if err := p.Add(plan.Entry{Kind: plan.RoBind, Src: t.SSHAgent, Dst: sshAgentAt}); err != nil {
			return err
		}
	}
	if t.Engine == nil || t.Engine.Socket == "" {
		return nil
	}
	if err := p.Add(plan.Entry{Kind: plan.RoBind, Src: t.Engine.Socket, Dst: dockerSocketAt}); err != nil {
		return err
	}
	for _, at := range t.Engine.links() {
		if err := p.Add(plan.Entry{Kind: plan.Symlink, Src: at, Dst: t.Engine.Dirs[at]}); err != nil {
			return err
		}
	}
	return nil
}

// links are the projects that the toolbox also has where the host has them: what `docker` makes of a relative path in a file
// is then right for the host's engine. A project in another one, or in a folder of the system, has no link.
func (e *Engine) links() (out []string) {
	done := append([]string{sandbox.Workspaces, "/etc"}, sandbox.SystemDirs...)
	for _, at := range slices.SortedFunc(maps.Keys(e.Dirs), func(a, b string) int { return strings.Compare(e.Dirs[a], e.Dirs[b]) }) {
		src := e.Dirs[at]
		if !slices.ContainsFunc(done, func(d string) bool { return src == d || strings.HasPrefix(src, d+"/") }) {
			out, done = append(out, at), append(done, src)
		}
	}
	return out
}

// startEngine starts the container engine in the sandbox. alive waits until it is up or has failed, and says from then on
// whether it runs. gone is called when it ends after it was up.
func (t *Toolbox) startEngine(dir string, limitMB uint64, tm *terminals, gone func()) (alive func() error, err error) {
	logName := filepath.Join(dir, "engine.log")
	logf, err := os.OpenFile(logName, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	defer logf.Close()
	null, err := os.Open(os.DevNull)
	if err != nil {
		return nil, err
	}
	defer null.Close()
	run := func(args ...string) (<-chan initshim.Event, error) {
		_, exited, err := tm.spawnWith(append([]string{sandbox.InitPath, "_engine"}, args...), tm.environ(""), "/", [3]*os.File{null, logf, logf})
		return exited, err
	}
	ended, err := run("run", strconv.FormatUint(limitMB, 10))
	if err != nil {
		return nil, err
	}
	answers, err := run("ready")
	if err != nil {
		return nil, err
	}
	started, over := make(chan struct{}), make(chan struct{})
	var failed error
	go func() {
		defer close(started)
		select {
		case e := <-answers:
			if e.Code == 0 && e.Signal == 0 {
				return
			}
		case <-over:
		}
		failed = fmt.Errorf("the container engine did not start: %s", lastLine(logName))
	}()
	go func() {
		<-ended
		close(over)
		if <-started; failed == nil { // else the keeper reads the reason first, and ends this
			gone()
		}
	}()
	return func() error {
		if <-started; failed != nil {
			return failed
		}
		select {
		case <-over:
			return errors.New("the container engine ended")
		default:
			return nil
		}
	}, nil
}

// lastLine is the end of a log, where the reason stands.
func lastLine(path string) string {
	b, _ := os.ReadFile(path)
	b = bytes.TrimSpace(b)
	b = b[bytes.LastIndexByte(b, '\n')+1:]
	return string(b[max(0, len(b)-1000):])
}

// serve takes the keeper's commands until the toolbox ends. argv0 is the tool; a request cannot name another program.
func (t *Toolbox) serve(path, argv0, hostHome string, tm *terminals) (*net.UnixListener, error) {
	l, err := toolwire.Listen(path)
	if err != nil {
		return nil, err
	}
	extra := append([]string{}, t.Env...)
	if t.SSHAgent != "" {
		extra = append(extra, "SSH_AUTH_SOCK="+sshAgentAt)
	}
	go toolwire.Serve(l, func(c *net.UnixConn, r toolwire.Request, files []*os.File) toolwire.Result {
		if r.Ask != nil {
			return toolwire.Refused(1, "bad request")
		}
		cwd := hostHome // a folder that only the agent's sandbox has
		if d := filepath.Clean(r.Cwd); strings.HasPrefix(d, sandbox.Workspaces+"/") {
			cwd = d
		}
		argv, env, grace := append([]string{argv0}, r.Args...), append(tm.environ(r.Term), extra...), 2*time.Second
		switch {
		case t.ownEngine():
			argv = append([]string{sandbox.InitPath, "_engine", "exec", "--"}, r.Args...)
			grace = 3 * containers.KillAfter // it ends the command in gVisor itself, which takes some calls of runsc
		case t.Engine != nil:
			argv = append([]string{argv0}, containers.HostArgs(r.Args, cwd, t.Engine.Dirs)...)
			for _, at := range t.Engine.links() {
				cwd = containers.HostPath(cwd, map[string]string{at: t.Engine.Dirs[at]})
			}
			env = append(env, "DOCKER_HOST=unix://"+dockerSocketAt, "PWD="+cwd)
		}
		id, exited, err := tm.spawnWith(argv, env, cwd, [3]*os.File{files[0], files[1], files[2]})
		if err != nil {
			return toolwire.Refused(126, "%v", err)
		}
		sig := toolwire.Signals(c)
		for {
			select {
			case e := <-exited:
				return toolwire.Result{Code: e.Code, Signal: e.Signal}
			case s, ok := <-sig:
				if ok {
					tm.cl.SignalGroup(id, int(s.(syscall.Signal)))
					continue
				}
				// whoever ran it is gone
				tm.cl.SignalGroup(id, int(syscall.SIGHUP))
				select {
				case <-exited:
				case <-time.After(grace):
					tm.cl.SignalGroup(id, int(syscall.SIGKILL))
				}
				return toolwire.Result{}
			}
		}
	})
	return l, nil
}

// watchKeeper calls gone when the keeper no longer answers.
func (t *Toolbox) watchKeeper(gone func()) {
	for missed := 0; missed < 3; time.Sleep(2 * time.Second) {
		if _, err := ctl.Call(t.Keeper, ctl.Request{Op: "ping"}); err != nil {
			missed++
		} else {
			missed = 0
		}
	}
	gone()
}

// spawnWith starts argv with its own stdio instead of a terminal of the session.
func (t *terminals) spawnWith(argv, env []string, cwd string, stdio [3]*os.File) (int, <-chan initshim.Event, error) {
	id, _, err := t.cl.Spawn(argv, env, cwd, false, stdio)
	if err != nil {
		return 0, nil, err
	}
	p := &proc{id: id, exited: make(chan initshim.Event, 1)}
	t.register(p)
	return id, p.exited, nil
}
