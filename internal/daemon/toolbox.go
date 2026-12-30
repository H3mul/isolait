package daemon

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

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
}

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
	if t.SSHAgent == "" {
		return nil
	}
	return p.Add(plan.Entry{Kind: plan.RoBind, Src: t.SSHAgent, Dst: sshAgentAt})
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
		id, exited, err := tm.spawnWith(append([]string{argv0}, r.Args...), append(tm.environ(r.Term), extra...), cwd, [3]*os.File{files[0], files[1], files[2]})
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
				case <-time.After(2 * time.Second):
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
