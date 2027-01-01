package daemon

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/containers"
	"github.com/H3mul/isolait/internal/ctl"
	"github.com/H3mul/isolait/internal/held"
	"github.com/H3mul/isolait/internal/mounts"
	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/plan"
	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/sandbox"
	"github.com/H3mul/isolait/internal/session"
)

// SpecFD is the descriptor the launcher passes the spec pipe as.
const SpecFD = 3

// RunFromFD reads the spec from SpecFD and runs the session. It is the body of the hidden `isolait daemon`
// command, executed inside the broker's namespaces.
func RunFromFD() error {
	var spec Spec
	if err := json.NewDecoder(os.NewFile(SpecFD, "spec")).Decode(&spec); err != nil {
		return fmt.Errorf("reading session spec: %w", err)
	}
	err := Run(spec)
	if err != nil {
		// stdout and stderr go to the session log; the launcher also looks here for the reason
		os.WriteFile(filepath.Join(session.Dir(spec.RuntimeBase, spec.ID), "error"), []byte(err.Error()+"\n"), 0o600)
	}
	return err
}

const (
	startupGrace = 2 * time.Second  // how long `start -d` waits for an agent that fails at once
	attachGrace  = 15 * time.Second // how long a session started attached waits for its first attach
)

type sessionState struct {
	mu       sync.Mutex
	state    func() string // detached or attached
	links    []string      // linked files in the profile's home
	seedWarn []string      // warnings from seeding the profile's home
	net      func() string // the network engine: up, or down with the reason
	netPID   func() int
	ports    func() []int // the open port grants
	guard    func() GuardStatus
	spec     Spec
	plan     *plan.Plan
	bins     sandbox.Binaries
	envNames []string
	egress   EgressStatus                      // the policy as the engine was last told, and the changes since start
	denied   []string                          // the denials that a command made, as the engine writes them
	refusals func(count string) []netd.Refusal // "" is as many as a status shows
	limits   limits
}

func (s *sessionState) status() Status {
	keeper := s.keeper()
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{ID: s.spec.ID, State: s.state(), Profile: s.spec.Profile, ProfileSource: s.spec.ProfileSource, Ephemeral: s.spec.Ephemeral, PID: os.Getpid(), Started: s.spec.Started, Workdir: s.spec.Workdir,
		Roots: s.bins.Roots, Ports: []int{}, EnvNames: s.envNames, Warnings: append(append([]string{}, s.bins.Warnings...), s.seedWarn...), Links: s.links}
	st.Network, st.Tools, st.Requests = s.net(), keeper.Tools, keeper.Requests
	st.RequestsWanted, st.NoClipboard, st.NoTitles, st.AnswerDelay = s.spec.Requests, s.spec.NoClipboard, s.spec.NoTitles, s.spec.AnswerDelay
	st.DockerSandbox = s.spec.DockerSandbox
	st.Guard = s.guard()
	st.Egress = s.egress
	if s.refusals != nil {
		st.Refusals = s.refusals("")
	}
	st.Egress.Allow = append([]string{}, s.egress.Allow...)
	st.Egress.Deny = append([]string{}, s.egress.Deny...)
	st.Ports = s.ports()
	st.Timed = append(slices.Clone(s.limits.on), keeper.Timed...)
	st.NetPID = s.netPID()
	if s.spec.LimitsNote != "" {
		st.Limits = LimitsStatus{Reason: s.spec.LimitsNote}
	} else {
		st.Limits = SelfUsage()
	}
	for _, e := range s.plan.Entries() {
		if e.Kind == plan.RoTmpfs {
			st.Masked = append(st.Masked, e.Dst)
		}
		if e.Kind == plan.Workspace {
			mode := "rw"
			if e.RO {
				mode = "ro"
			}
			st.Mounts = append(st.Mounts, MountInfo{Path: e.Dst, Src: e.Src, Mode: mode})
		}
	}
	return st
}

// seedHome fills home from the skeleton and the profile's declared part. Links are resolved here, as a push does;
// the policy keeps credentials and isolait's own directories out of the home.
func seedHome(spec Spec, home, manifestPath string) ([]string, error) {
	chain, err := config.ProfileChain(spec.GlobalDir, spec.Profile)
	if err != nil {
		return nil, err
	}
	srcs := make([]profile.Source, len(chain))
	for i, pf := range chain {
		srcs[i] = pf.Source
	}
	base, err := sandbox.SkelFiles(sandbox.SkelDir)
	if err != nil {
		return nil, err
	}
	pol := profile.Policy{HostHome: spec.HostHome, Protect: []string{spec.GlobalDir, spec.StateDir, spec.RuntimeBase}, Allow: spec.AllowSensitiveLink}
	return profile.Seed(home, manifestPath, base, srcs, pol)
}

// Run builds the sandbox for spec, serves the control socket until the session ends, then cleans up.
// It must run in the broker's mount namespace.
func Run(spec Spec) error {
	dir := session.Dir(spec.RuntimeBase, spec.ID)
	if err := os.WriteFile(filepath.Join(dir, "pid"), []byte(fmt.Sprintln(os.Getpid())), 0o600); err != nil {
		return err
	}
	stage := filepath.Join(dir, "stage")
	empty := filepath.Join(dir, "empty")
	for _, d := range []string{stage, empty} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return err
		}
	}
	// the home the agent sees and the manifest that records what was applied to it
	var home, manifestPath string
	var seedWarn []string
	if spec.Toolbox != nil {
		home, manifestPath = filepath.Join(dir, "home"), filepath.Join(dir, "manifest.json")
		if err := os.Mkdir(home, 0o700); err != nil {
			return err
		}
		if err := spec.Toolbox.fillHome(spec.HostHome, home); err != nil {
			return err
		}
	} else if spec.Ephemeral {
		// seeded from the declared part into the runtime directory and removed with it: the state directory is never
		// touched, so the profile's persistent live home is neither read nor modified
		home, manifestPath = filepath.Join(dir, "home"), filepath.Join(dir, "manifest.json")
		if err := os.Mkdir(home, 0o700); err != nil {
			return err
		}
		w, err := seedHome(spec, home, manifestPath)
		if err != nil {
			return fmt.Errorf("seeding ephemeral profile %s: %w", spec.Profile, err)
		}
		seedWarn = w
	} else {
		if err := profile.Ensure(spec.GlobalDir, spec.StateDir, spec.Profile); err != nil {
			return err
		}
		home, manifestPath = profile.LiveHome(spec.StateDir, spec.Profile), profile.ManifestPath(spec.StateDir, spec.Profile)
		if !profile.Seeded(spec.StateDir, spec.Profile) { // the declared part is read once, when the live home is created
			w, err := seedHome(spec, home, manifestPath)
			if err != nil {
				return fmt.Errorf("seeding profile %s: %w", spec.Profile, err)
			}
			seedWarn = w
		}
	}
	manifest, err := profile.LoadManifest(manifestPath)
	if err != nil {
		return err
	}
	if err := syscall.Mount("tmpfs", stage, "tmpfs", 0, "mode=0755"); err != nil {
		return fmt.Errorf("mounting the stage: %w", err)
	}
	if err := syscall.Mount("", stage, "", syscall.MS_SHARED, ""); err != nil {
		syscall.Unmount(stage, syscall.MNT_DETACH)
		return fmt.Errorf("making the stage shared: %w", err)
	}
	defer syscall.Unmount(stage, syscall.MNT_DETACH) // error paths; the normal path unmounts before removing the directory

	deny, err := mounts.NewDenyList([]string{spec.HostHome}, []string{spec.GlobalDir, spec.StateDir, spec.RuntimeBase})
	if err != nil {
		return err
	}
	also, err := agentsBeside(spec)
	if err != nil {
		return err
	}
	bins, err := sandbox.ResolveBinaries(sandbox.BinOptions{Agent: spec.Agent[0], Also: also, HostPath: spec.HostPath,
		InheritPath: spec.InheritPath, Tools: spec.Tools, Home: spec.HostHome, Deny: deny.CheckPath})
	if err != nil {
		return err
	}
	env, err := sandbox.BuildEnv(spec.HostEnv, spec.EnvNames, spec.InheritEnv,
		map[string]string{"ISOLAIT": "1", "ISOLAIT_SESSION": spec.ID, "ISOLAIT_ENV": agentenv.Dir, "HOME": spec.HostHome, "USER": spec.User, "LOGNAME": spec.User, "PATH": bins.Path()})
	if err != nil {
		return err
	}
	// the sandbox's resolver is the gateway, where the network engine answers DNS with the host's resolver
	resolv := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver "+netd.GatewayAddr.String()+"\noptions timeout:3 attempts:2\n"), 0o644); err != nil {
		return err
	}
	var engine *netEngine
	envDir, notes := filepath.Join(dir, "env"), filepath.Join(dir, "notes")
	about, err := agentenv.NewWriter(envDir, notes)
	if err != nil {
		return err
	}
	if spec.NoAgentNotes {
		notes = ""
	}
	pasted := ""
	if spec.Toolbox == nil { // a tool has no use for what the user pastes to the agent
		pasted = PastedDir(spec.RuntimeBase, spec.ID)
		if err := os.Mkdir(pasted, 0o700); err != nil {
			return err
		}
	}
	standIns := StandInDir(spec.RuntimeBase, spec.ID) // the keeper fills it when the user allows a tool
	if err := os.Mkdir(standIns, 0o700); err != nil {
		return err
	}
	bs := sandbox.Spec{Engine: spec.Toolbox.ownEngine(), StandIns: standIns, ResolvConf: resolv, EnvDir: envDir, PastedDir: pasted, NotesDir: notes, HostHome: spec.HostHome, AgentHome: home, Stage: stage, AllowUserns: spec.AllowUserns,
		Env: env, UID: spec.UID, GID: spec.GID, InitExe: spec.InitExe, InitArgs: spec.InitArgs, Bwrap: spec.Bwrap}
	p, err := sandbox.BuildPlan(bs)
	if err != nil {
		return err
	}
	if err := sandbox.AddBinaries(p, bins); err != nil {
		return err
	}
	if spec.Toolbox != nil {
		if err := spec.Toolbox.addTo(p); err != nil {
			return err
		}
	}
	var store *containers.Store
	if spec.Toolbox.ownEngine() {
		if store, err = containers.NewStore(filepath.Join(spec.StateDir, "engines"), spec.Toolbox.Engine.Limit); err != nil {
			return err
		}
		defer store.Remove() // for an error; the normal path does it before the session counts as gone
		if err := p.Add(plan.Entry{Kind: plan.Bind, Src: store.Dir, Dst: containers.StoreAt}); err != nil {
			return err
		}
	}
	hm := &hotMounts{stage: stage, empty: empty, plan: p, deny: deny, opened: map[string]bool{}, hold: map[string]*held.Set{}, folder: map[string]string{}, id: spec.ID, strict: spec.Toolbox != nil,
		guard: mounts.Guard{Files: spec.GuardFiles, Open: spec.GuardOpen, Git: spec.Git, Home: spec.HostHome}}
	defer hm.releaseHold()
	hold, holdNotes, copyOut := hm.takeHold(sandbox.Workspaces+"/"+spec.Name, spec.Workdir, spec.RO, spec.Hold)
	layers, err := mounts.MountWorkspace(stage, spec.Name, spec.Workdir, spec.RO, empty, deny, hm.guardOf(spec.Hold), hold...)
	if err != nil {
		return err
	}
	real, _ := filepath.EvalSymlinks(spec.Workdir)
	dst, err := hm.record(spec.Name, real, spec.RO, layers)
	if err != nil {
		return err
	}
	if err := hm.checkHeld(dst); err != nil {
		return err
	}
	holdNotes = append(holdNotes, copyOut()...)
	bs.Chdir, hm.start = dst, dst
	if err := about.Update(agentPolicy(spec, p, hm.status(), newEgressStatus(spec.Egress), nil), []agentenv.Denied{}); err != nil {
		return err
	}
	bs.OnNetns = func(pid int) error {
		var err error
		engine, err = startNetEngine(spec.InitExe, pid, spec.NetTest, spec.Egress, os.Stderr)
		return err
	}

	box, cl, err := sandbox.Launch(bs, p, os.Stderr)
	if err != nil {
		return err
	}
	defer cl.Close()
	defer engine.stop()
	if spec.Egress.Record != "" {
		defer writeRecording(spec.Egress.Record, engine) // runs before the engine stops: its recording is still there
	}

	argv := append([]string{bins.AgentPath}, spec.Agent[1:]...)
	tm := newTerminals(cl, argv, env, dst)
	tm.typed = spec.Agent[0]
	tm.onUse = func() { session.Touch(spec.RuntimeBase, spec.ID) }
	if spec.Toolbox != nil {
		// nothing runs before the keeper sends a command
	} else if spec.Detached {
		if err := tm.StartNow(spec.Term, 80, 24); err != nil {
			box.Kill()
			return fmt.Errorf("starting the agent: %w", err)
		}
	} else {
		tm.deferred = true // the first attach starts the agent with its terminal
	}
	defer tm.Close()
	var attachSrv *net.UnixListener
	if spec.Toolbox != nil {
		attachSrv, err = spec.Toolbox.serve(RunPath(spec.RuntimeBase, spec.ID), bins.AgentPath, spec.HostHome, tm)
	} else {
		attachSrv, err = tm.Listen(session.AttachPath(spec.RuntimeBase, spec.ID))
	}
	if err != nil {
		box.Kill()
		return err
	}
	defer attachSrv.Close()

	st := &sessionState{state: tm.State, spec: spec, plan: p, bins: bins, seedWarn: append(append(seedWarn, holdNotes...), layers.Notes...), guard: hm.status, links: profile.Links(manifest), net: func() string { return engine.status() }, netPID: func() int { return engine.pid() },
		egress: newEgressStatus(spec.Egress), refusals: func(n string) []netd.Refusal { return engine.refusals(n) },
		ports: func() []int {
			if p, err := openPorts(engine); err == nil {
				return p
			}
			return []int{}
		}}
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		st.envNames = append(st.envNames, k)
	}
	sort.Strings(st.envNames)

	srv, err := ctl.Listen(session.SocketPath(spec.RuntimeBase, spec.ID))
	if err != nil {
		box.Kill()
		return err
	}
	hm.box = box
	changed, stopAbout := st.describe(about)
	defer stopAbout()
	stopTime := sync.OnceFunc(st.keepTime(engine.command, hm, changed))
	defer stopTime()
	if spec.RogueMount {
		hm.beforeVerify = func() {
			os.Mkdir(filepath.Join(stage, "rogue"), 0o755)
			syscall.Mount("tmpfs", filepath.Join(stage, "rogue"), "tmpfs", 0, "")
		}
	}
	go hm.watch(&st.mu)
	exited := make(chan struct{})
	go func() { box.Wait(); close(exited) }()
	stopping := make(chan struct{})
	var once sync.Once
	var waiters sync.WaitGroup // `start -d` callers waiting to hear whether the agent survived
	if spec.Toolbox != nil {
		go spec.Toolbox.watchKeeper(func() { once.Do(func() { close(stopping) }) })
	} else if !spec.Detached {
		time.AfterFunc(attachGrace, func() { // the launcher died before attaching: do not keep an agentless session
			if tm.neverStarted() {
				once.Do(func() { close(stopping) })
			}
		})
	}
	alive := func() error { return nil }
	if store != nil {
		// not before the keeper asks, which is after its last mount: gVisor has the directories that are there when it starts
		start := sync.OnceValues(func() (func() error, error) {
			return spec.Toolbox.startEngine(dir, store.LimitMB, tm, func() { once.Do(func() { close(stopping) }) })
		})
		alive = func() error {
			up, err := start()
			if err != nil {
				return err
			}
			return up()
		}
	}
	go srv.Serve(func(r ctl.Request) (any, error) {
		defer func() {
			if !slices.Contains([]string{"ping", "alive", "status", "wait-startup", "agent-policy", "ask-open", "look-mount"}, r.Op) {
				changed()
			}
		}()
		switch r.Op {
		case "ping":
			return "pong", nil
		case "alive": // for the keeper: whether the toolbox can take a command; the first time it starts the engine
			return "yes", alive()
		case "status":
			return st.status(), nil
		case "tool-base": // for the keeper: how to make a tool's sandbox like this one
			b := ToolBase{Spec: spec}
			b.Spec.HostEnv, b.Spec.EnvNames, b.Spec.InheritEnv = nil, nil, false
			st.mu.Lock()
			defer st.mu.Unlock()
			b.Workspaces, b.Spec.GuardOpen = hm.workspaces()
			return b, nil
		case "agent-policy": // what `isolait whoami` shows in the leader prompt
			p, _ := st.about()
			return p, nil
		case "mount", "look-mount": // args: a MountAsk as JSON
			var a MountAsk
			if len(r.Args) != 1 || json.Unmarshal([]byte(r.Args[0]), &a) != nil || !filepath.IsAbs(a.Src) || !slices.Contains([]string{"", "ro", "rw"}, a.Mode) {
				return nil, fmt.Errorf("%s needs an absolute source and a mode", r.Op)
			}
			if r.Op == "look-mount" {
				return hm.lookMount(a)
			}
			return st.mount(hm, a, deny)
		case "unmount": // args: name, "force" or ""
			if len(r.Args) != 2 {
				return nil, fmt.Errorf("unmount needs a name")
			}
			st.mu.Lock()
			defer st.mu.Unlock()
			err := hm.Remove(r.Args[0], r.Args[1] == "force")
			if err == nil { // nothing is left to close
				st.limits.dropIn(sandbox.Workspaces + "/" + r.Args[0])
			}
			return "unmounted", err
		case "allow-write", "deny-write": // args: a path in the sandbox, or relative to the starting directory
			// and, for a held folder, the plan the user agreed to and "force"; then how long
			if len(r.Args) != 4 {
				return nil, fmt.Errorf("%s needs a path, a plan, a mode and a time", r.Op)
			}
			d, err := time.ParseDuration(r.Args[3])
			if err != nil {
				return nil, err
			}
			st.mu.Lock()
			defer st.mu.Unlock()
			if r.Op == "allow-write" {
				return st.openWriteFor(hm, r.Args[0], r.Args[1], r.Args[2] == "force", d)
			}
			c, err := hm.CloseWrite(r.Args[0], r.Args[2] == "force")
			if err == nil {
				st.limits.drop("write", c.Path)
			}
			return c, err
		case "egress-learn": // the learn-mode recording
			return engine.learned()
		case "egress": // args: "allow" or "deny", then a level, host:NAME or cidr:RANGE, then how long
			if len(r.Args) != 3 {
				return nil, fmt.Errorf("egress needs allow or deny, an argument and a time")
			}
			d, err := time.ParseDuration(r.Args[2])
			if err != nil {
				return nil, err
			}
			st.mu.Lock()
			defer st.mu.Unlock()
			return st.egressFor(engine.command, spec.ID, r.Args[0], r.Args[1], d)
		case "allow-ports", "deny-ports": // args: the port or range, then how long
			if len(r.Args) != 2 {
				return nil, fmt.Errorf("%s needs a port or range and a time", r.Op)
			}
			d, err := time.ParseDuration(r.Args[1])
			if err != nil {
				return nil, err
			}
			st.mu.Lock()
			defer st.mu.Unlock()
			return st.portsFor(engine, r.Op == "allow-ports", r.Args[0], d)
		case "ask", "ask-end", "ask-open", "ask-answer":
			return tm.questionOp(r)
		case "reload": // args: a Live as JSON
			var l Live
			if len(r.Args) != 1 || json.Unmarshal([]byte(r.Args[0]), &l) != nil {
				return nil, fmt.Errorf("reload needs the settings")
			}
			old := st.reload(l)
			tm.tellAll(attach.Settings, attach.SettingsMsg{Leader: l.Leader, Clipboard: l.Clipboard, Titles: l.Status})
			return old, nil
		case "wait-startup":
			waiters.Add(1)
			defer waiters.Done()
			return tm.WaitStartup(startupGrace), nil
		case "stop":
			once.Do(func() { close(stopping) })
			return "stopping", nil
		}
		return nil, fmt.Errorf("unknown operation %q", r.Op)
	})

	select {
	case <-stopping:
		cl.Shutdown()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			box.Kill()
		}
	case <-tm.done: // the agent exited: the session ends with it
		waiters.Wait()
		time.Sleep(100 * time.Millisecond) // let a waiting `start -d` write its answer before the process goes
		cl.Shutdown()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			box.Kill()
		}
	case <-exited: // init gone: the session ends with it
	}
	if _, err := os.Stat(KeeperPath(spec.RuntimeBase, spec.ID)); err == nil { // the tools end with the session
		ctl.Call(KeeperPath(spec.RuntimeBase, spec.ID), ctl.Request{Op: "stop"})
	}
	srv.Close()
	stopTime()
	stopAbout()
	hm.close()
	syscall.Unmount(stage, syscall.MNT_DETACH) // lazy: takes the workspace and mask mounts below it along
	if store != nil {
		store.Remove()
	}
	hm.releaseHold() // before the session counts as gone: the next one can take the layers
	return session.Remove(spec.RuntimeBase, spec.ID)
}

// writeRecording saves a learn-mode session's recording as JSON, readable only by the user (0600). A failure is reported
// on the session's stderr; the session is already ending.
func writeRecording(path string, n *netEngine) {
	recs, err := n.learned()
	if err != nil {
		fmt.Fprintf(os.Stderr, "egress: the recording could not be read: %v\n", err)
		return
	}
	b, _ := json.MarshalIndent(recs, "", "  ")
	if err := profile.WriteAtomic(path, append(b, '\n'), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "egress: the recording could not be written to %s: %v\n", path, err)
	}
}

// agentsBeside are the agents that can be started from the session's command, such as a shell: all that isolait knows, unless
// the command is one of them. The sandbox of a secret tool gets none.
func agentsBeside(spec Spec) ([]string, error) {
	if spec.Toolbox != nil {
		return nil, nil
	}
	cat, err := netd.NewCatalog(nil)
	if err != nil || slices.Contains(cat.Agents(), filepath.Base(spec.Agent[0])) {
		return nil, err
	}
	return cat.Agents(), nil
}
