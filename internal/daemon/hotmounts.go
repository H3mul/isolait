package daemon

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/H3mul/isolait/internal/ctl"
	"github.com/H3mul/isolait/internal/held"
	"github.com/H3mul/isolait/internal/mountcheck"
	"github.com/H3mul/isolait/internal/mounts"
	"github.com/H3mul/isolait/internal/plan"
	"github.com/H3mul/isolait/internal/sandbox"
	"golang.org/x/sys/unix"
)

// hotMounts adds and removes workspaces while the agent runs. Every change is made by the broker into the
// shared stage (the sandbox is never entered), and the sandbox's real mount table is compared with the plan
// afterwards; a mismatch is rolled back.
type hotMounts struct {
	mu    sync.Mutex
	stage string
	empty string
	plan  *plan.Plan
	deny  *mounts.DenyList
	box   *sandbox.Sandbox

	guard  mounts.Guard
	hold   map[string]*held.Set // layers for held folders, by workspace
	folder map[string]string    // held folders and ones let out, by path in the sandbox: the path in the workspace
	id     string               // the session
	asked  map[string]Hold      // what Add and the start were asked to hold, by workspace
	strict bool                 // a folder that cannot be held is an error, not a note
	start  string               // the starting directory in the sandbox
	opened map[string]bool      // guarded paths the user made writable
	lost   []plan.Entry         // layers that could not be put back yet, see restore
	closed bool

	beforeVerify func() // tests only: runs between the mount and its verification
}

// Blocker is a sandbox process that still uses a mount.
type Blocker struct {
	PID  int    `json:"pid"`
	Comm string `json:"comm"`
	Use  string `json:"use"` // cwd, an open file or a mapping
}

// BusyError is returned by Remove when processes still use the mount.
type BusyError struct {
	Name     string
	Blockers []Blocker
	Why      string // instead of the way to go on by force
}

func (e *BusyError) Error() string {
	return fmt.Sprintf("%s is in use by %s; %s", e.Name, e.who(), cmp.Or(e.Why, "stop them or use --force"))
}

func (e *BusyError) who() string {
	var parts []string
	for i, b := range e.Blockers {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("and %d more", len(e.Blockers)-5))
			break
		}
		parts = append(parts, fmt.Sprintf("%s (pid %d, %s)", b.Comm, b.PID, b.Use))
	}
	return strings.Join(parts, ", ")
}

// MountAsk is a mount to make or to change.
type MountAsk struct {
	Src  string `json:"src"`            // absolute
	As   string `json:"as,omitempty"`   // the name; empty: that of the mount that Src has, or its own
	Mode string `json:"mode,omitempty"` // ro or rw; empty: as it is now, or rw
	Was  string `json:"was,omitempty"`  // the mode of the mount that the caller saw; empty: none. Another one now is an error
	Same string `json:"same,omitempty"` // the mounts.Source.Same that the user was shown
	Hold Hold   `json:"hold"`
}

// lookMount says what a would do. Its MountInfo has the mode that would hold then. A changes nothing when Already is set.
func (h *hotMounts) lookMount(a MountAsk) (MountInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, mi, err := h.look(a)
	return mi, err
}

// look finds the mount that a means: the one with its name, else the one of its source. The entry is empty when there is none.
func (h *hotMounts) look(a MountAsk) (ws plan.Entry, mi MountInfo, err error) {
	real, err := filepath.EvalSymlinks(a.Src)
	if err != nil {
		return ws, mi, err
	}
	if a.As != "" && !mounts.ValidName(a.As) {
		return ws, mi, fmt.Errorf("invalid mount name %q: use letters, digits, '.', '_' and '-' (at most 64, starting with a letter or digit)", a.As)
	}
	name := cmp.Or(a.As, mounts.NameFor(a.Src))
	fi, err := os.Stat(real)
	if err != nil {
		return ws, mi, err
	}
	mi = MountInfo{Path: sandbox.Workspaces + "/" + name, Src: real, Mode: cmp.Or(a.Mode, mode(!fi.IsDir()))}
	var same []plan.Entry
	var at []string
	for _, e := range h.plan.Entries() {
		if e.Kind != plan.Workspace {
			continue
		}
		mine := e.Src == real || h.shows(e, real)
		if e.Dst == mi.Path && mine {
			same = []plan.Entry{e}
			break
		}
		if e.Dst == mi.Path && (a.As != "" || len(same) == 0) {
			ws = e
		}
		if mine && a.As == "" {
			same, at = append(same, e), append(at, filepath.Base(e.Dst))
		}
	}
	switch {
	case len(same) > 1:
		return ws, mi, fmt.Errorf("%s is mounted as %s; name one of them with --as", real, strings.Join(at, " and "))
	case len(same) == 0 && ws.Dst != "":
		return ws, mi, fmt.Errorf("a mount named %q already exists (%s); choose another name with --as", name, ws.Src)
	case len(same) == 0:
		return ws, mi, nil
	}
	ws = same[0]
	mi.Path, mi.Was = ws.Dst, mode(ws.RO)
	mi.Mode = cmp.Or(a.Mode, mi.Was)
	mi.Already = mi.Mode == mi.Was && h.shows(ws, real)
	return ws, mi, nil
}

func mode(ro bool) string {
	if ro {
		return "ro"
	}
	return "rw"
}

// shows says whether the mount e is the file or directory that path is now, and not one that was replaced.
func (h *hotMounts) shows(e plan.Entry, path string) bool {
	was, err := os.Stat(filepath.Join(h.stage, filepath.Base(e.Dst)))
	if err != nil {
		return false
	}
	now, err := os.Stat(path)
	return err == nil && os.SameFile(was, now)
}

// Mount makes the mount that a names, or gives it the mode of a.
func (h *hotMounts) Mount(a MountAsk, deny *mounts.DenyList) (MountInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ws, mi, err := h.look(a)
	switch {
	case err != nil:
		return mi, err
	case mi.Was != a.Was && a.Was == "":
		return mi, fmt.Errorf("%s is mounted already, at %s", mi.Src, mi.Path)
	case mi.Was != a.Was:
		return mi, fmt.Errorf("the mount %s was changed or removed meanwhile; nothing was done", mi.Path)
	case mi.Already:
		return mi, nil
	case mi.Was == "":
		return h.add(a.Src, mi, a.Hold, deny)
	}
	return h.change(ws, a.Src, mi, a.Hold, deny)
}

// toolsWait is how long the keeper may take to end the sandboxes of tools that do nothing.
const toolsWait = 20 * time.Second

// toolsIn ends the sandboxes of the session's tools, which have mounts of their own, and names the tools that work in one.
func (s *sessionState) toolsIn() ([]string, error) {
	resp, err := ctl.CallWait(KeeperPath(s.spec.RuntimeBase, s.spec.ID), ctl.Request{Op: "leave"}, toolsWait)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ECONNREFUSED) {
		return nil, nil // without a keeper there are no tools
	} else if err != nil {
		return nil, fmt.Errorf("the sandboxes of the secret tools could not be ended: %w", err)
	}
	var names []string
	return names, json.Unmarshal(resp.Data, &names)
}

// mount is Mount in a session, whose tools work in sandboxes of their own. It asks the keeper without the session's lock: the
// keeper asks the session too.
func (s *sessionState) mount(hm *hotMounts, a MountAsk, deny *mounts.DenyList) (MountInfo, error) {
	if a.Same != "" {
		deny = deny.Only(a.Same)
	}
	narrow := a.Was == "rw" && a.Mode == "ro"
	if narrow {
		if names, err := s.toolsIn(); err != nil {
			return MountInfo{}, err
		} else if len(names) > 0 {
			return MountInfo{}, fmt.Errorf("%s works in a sandbox of its own and could go on writing; try again when it has ended", strings.Join(names, ", "))
		}
	}
	s.mu.Lock()
	mi, err := hm.Mount(a, deny)
	if err == nil && mi.Was != "" && !mi.Already {
		s.limits.dropIn(mi.Path)
	}
	s.mu.Unlock()
	if err == nil && narrow { // one that began meanwhile has the mount as it was; the next gets the new one
		names, e := s.toolsIn()
		if e != nil {
			names = append(names, "perhaps a secret tool ("+e.Error()+")")
		}
		if len(names) > 0 {
			mi.Late = strings.Trim(mi.Late+", "+strings.Join(names, ", "), ", ")
		}
	}
	return mi, err
}

func (h *hotMounts) add(src string, mi MountInfo, hold Hold, deny *mounts.DenyList) (MountInfo, error) {
	h.restore()
	dst, name, ro := mi.Path, filepath.Base(mi.Path), mi.Mode == "ro"
	layers, notes, copyOut := h.takeHold(dst, src, ro, hold)
	m, err := mounts.MountWorkspace(h.stage, name, src, ro, h.empty, deny, h.guardOf(hold), layers...)
	if err != nil {
		h.dropHold(dst)
		return MountInfo{}, err
	}
	if _, err = h.record(name, mi.Src, ro, m); err == nil {
		err = h.checked(dst, "mounting")
	}
	if err != nil {
		h.detach(name)
		h.forget(dst)
		return MountInfo{}, err
	}
	mi.Notes = slices.Concat(notes, m.Notes, copyOut())
	return mi, nil
}

// checked compares what was mounted at dst with what was asked for, and with the plan.
func (h *hotMounts) checked(dst, doing string) error {
	if err := h.checkHeld(dst); err != nil {
		return err
	}
	if err := h.verify(); err != nil {
		return fmt.Errorf("the sandbox's mounts do not match the plan after %s %s; rolled back: %w", doing, filepath.Base(dst), err)
	}
	return nil
}

// change replaces the mount ws by one of src in the mode of mi. The sandbox has the old one or the new one at any moment, each
// with all its layers. On a failure it is as before.
func (h *hotMounts) change(ws plan.Entry, src string, mi MountInfo, hold Hold, deny *mounts.DenyList) (MountInfo, error) {
	dst, name, ro := ws.Dst, filepath.Base(ws.Dst), mi.Mode == "ro"
	narrow := ro && !ws.RO
	if narrow {
		if b := Blockers(h.box.ChildPID, dst); len(b) > 0 {
			return mi, &BusyError{Name: dst, Blockers: b, Why: "they could go on writing; end them, or let them leave the directory, first"}
		}
	}
	h.restore()
	at := filepath.Join(h.stage, name)
	old, err := mounts.Keep(at)
	if err != nil {
		return mi, err
	}
	defer unix.Close(old)
	ids, err := mountIDs(h.box.ChildPID, dst)
	if err != nil {
		return mi, err
	}
	planned, opened, folder, asked, lost, set := h.plan.Copy(), maps.Clone(h.opened), maps.Clone(h.folder), h.asked[dst], h.lost, h.hold[dst]
	back := func() {
		*h.plan, h.opened, h.folder, h.asked[dst], h.lost = planned, opened, folder, asked, lost
		if now := h.hold[dst]; now != nil && set == nil {
			now.Close()
			delete(h.hold, dst)
		}
	}
	// what the user guarded in this session stays guarded, also over a time as read-only; what was opened does not stay open
	hold.Dir = cmp.Or(hold.Dir, asked.Dir)
	hold.Guard, hold.Shut = append(slices.Clone(asked.Guard), hold.Guard...), append(slices.Clone(asked.Shut), hold.Shut...)
	h.clear(dst)
	layers, notes, copyOut := h.takeHold(dst, src, ro, hold)
	m, err := mounts.ReplaceWorkspace(h.stage, name, src, ro, h.empty, deny, h.guardOf(hold), layers...)
	if err != nil {
		back()
		return mi, err
	}
	fresh := &plan.Plan{}
	if _, err = sandbox.AddWorkspace(fresh, name, mi.Src, ro, m.Layers); err == nil {
		err = h.plan.ReplaceTree(dst, fresh.Entries())
	}
	if err == nil {
		err = h.checked(dst, "changing")
	}
	if err != nil {
		if e := mounts.PutBack(old, at); e != nil {
			h.detach(name)
			h.forget(dst)
			return mi, fmt.Errorf("%w; the old mount could not be put back (%v), so %s is not mounted any more", err, e, dst)
		}
		back()
		return mi, err
	}
	for _, p := range m.Opened {
		h.opened[dst+"/"+p] = true
	}
	mi.Notes = slices.Concat(notes, m.Notes, copyOut())
	if b := holders(h.box.ChildPID, ids); len(b) > 0 {
		who := (&BusyError{Blockers: b}).who()
		if narrow { // it came after the look above
			mi.Late = who
		} else {
			mi.Notes = append(mi.Notes, fmt.Sprintf("%s still has %s as it was, and no working directory if it is in there: enter the directory again, or start the program again", who, dst))
		}
	}
	if narrow {
		mi.Notes = append(mi.Notes, h.alsoWritable(dst, mi.Src)...)
	}
	return mi, nil
}

// alsoWritable names the other mounts through which the sandbox can write to src or to a part of it.
func (h *hotMounts) alsoWritable(dst, src string) (out []string) {
	for _, e := range h.plan.Entries() {
		if e.Kind != plan.Workspace || e.RO || e.Dst == dst {
			continue
		}
		if rel, ok := strings.CutPrefix(src+"/", e.Src+"/"); ok || h.shows(e, src) {
			out = append(out, fmt.Sprintf("%s is still writable at %s", src, strings.TrimSuffix(e.Dst+"/"+rel, "/")))
		} else if strings.HasPrefix(e.Src, src+"/") {
			out = append(out, fmt.Sprintf("%s is still writable at %s", e.Src, e.Dst))
		}
	}
	return out
}

// workspaces lists the mounted directories as they are now, for a sandbox that shall not write more on the host than this
// one: the folders that are held, and the guarded files that are open.
func (h *hotMounts) workspaces() (out []Workspace, open []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.plan.Entries() {
		if e.Kind != plan.Workspace {
			continue
		}
		w := Workspace{Src: e.Src, Name: filepath.Base(e.Dst), RO: e.RO, Hold: Hold{Dir: h.asked[e.Dst].Dir}}
		for _, l := range h.plan.Entries() {
			if rel, ok := strings.CutPrefix(l.Dst, e.Dst+"/"); ok && l.Kind == plan.Held {
				w.Hold.Folders = append(w.Hold.Folders, rel)
			}
		}
		out = append(out, w)
	}
	// ponytail: open files are followed for one directory only, because guard_open is one list for all; with more
	// directories a tool sees these files as read-only
	if len(out) == 1 {
		for p := range h.opened {
			if rel, ok := strings.CutPrefix(p, sandbox.Workspaces+"/"+out[0].Name+"/"); ok {
				open = append(open, rel)
			}
		}
		sort.Strings(open)
	}
	return out, open
}

// checkHeld fails in a strict sandbox when a folder of the workspace dst that should be held is not.
func (h *hotMounts) checkHeld(dst string) error {
	for _, g := range h.asked[dst].Guard {
		on := func(e plan.Entry) bool {
			return e.Kind == plan.Guard && e.RO && (e.Dst == dst+"/"+g || strings.HasPrefix(dst+"/"+g, e.Dst+"/"))
		}
		if _, err := os.Lstat(filepath.Join(h.stage, filepath.Base(dst), g)); err == nil && !h.asked[dst].ro && !slices.ContainsFunc(h.plan.Entries(), on) {
			return fmt.Errorf("%s/%s was made read-only in this session and cannot be now", dst, g)
		}
	}
	if !h.strict {
		return nil
	}
	for _, f := range h.asked[dst].Folders {
		if !slices.ContainsFunc(h.plan.Entries(), func(e plan.Entry) bool { return e.Kind == plan.Held && e.Dst == dst+"/"+f }) {
			return fmt.Errorf("%s/%s could not be held in the tool's sandbox", dst, f)
		}
	}
	return nil
}

// guardOf is the guard of a workspace with hold.
func (h *hotMounts) guardOf(hold Hold) mounts.Guard {
	g := h.guard
	g.Files = append(slices.Clone(g.Files), hold.Guard...)
	g.Open = slices.DeleteFunc(append(slices.Clone(g.Open), hold.Open...), func(p string) bool {
		return slices.Contains(hold.Guard, filepath.Clean(p)) || slices.Contains(hold.Shut, filepath.Clean(p))
	})
	return g
}

// detach lazily unmounts stage/name (with anything stacked on it) and removes the directory.
func (h *hotMounts) detach(name string) {
	dir := filepath.Join(h.stage, name)
	mounts.Unmount(dir)
	os.Remove(dir)
}

// Remove unmounts /workspaces/<name>. Without force it refuses while sandbox processes use the mount.
func (h *hotMounts) Remove(name string, force bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	dst := sandbox.Workspaces + "/" + name
	found := false
	for _, e := range h.plan.Entries() {
		if e.Kind == plan.Workspace && e.Dst == dst {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("no mount named %q", name)
	}
	if !force {
		if b := Blockers(h.box.ChildPID, dst); len(b) > 0 {
			return &BusyError{Name: name, Blockers: b}
		}
	}
	h.restore()
	h.detach(name)
	h.forget(dst)
	if err := mountcheck.Verify(h.box.ChildPID, h.plan); err != nil {
		return fmt.Errorf("unmounted %s but the sandbox's mounts do not match the plan: %w", name, err)
	}
	return nil
}

// Blockers lists processes in the sandbox's PID namespace whose working directory, root, open files or
// mappings are at or below dir (a path inside the sandbox). ref is any process of the sandbox, as seen here.
func Blockers(ref int, dir string) []Blocker {
	under := func(p string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }
	return users(ref, func(link string) bool {
		t, err := os.Readlink(link)
		return err == nil && under(t)
	}, under)
}

// mountIDs are those of the mounts at and below dir, in the sandbox that the process ref belongs to.
func mountIDs(ref int, dir string) (map[uint64]bool, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/mountinfo", ref))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	table, err := mountcheck.Parse(f)
	ids := map[uint64]bool{}
	for _, m := range table {
		if m.Point == dir || strings.HasPrefix(m.Point, dir+"/") {
			ids[m.ID] = true
		}
	}
	return ids, err
}

// holders are the processes that use one of the mounts ids, which are not in the sandbox any more: their paths say nothing.
// ponytail: a program that mapped a file and closed it while the mount was changed is not seen; a map names no mount.
func holders(ref int, ids map[uint64]bool) []Blocker {
	return users(ref, func(link string) bool {
		var st unix.Statx_t
		return unix.Statx(unix.AT_FDCWD, link, 0, unix.STATX_MNT_ID, &st) == nil && ids[st.Mnt_id]
	}, func(string) bool { return false })
}

// users lists the processes in the PID namespace of ref with a link of /proc that on accepts, or a mapped file under a path.
func users(ref int, on, under func(string) bool) []Blocker {
	ns, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", ref))
	if err != nil {
		return nil
	}
	entries, _ := os.ReadDir("/proc")
	var out []Blocker
	for _, de := range entries {
		pid, err := strconv.Atoi(de.Name())
		if err != nil {
			continue
		}
		if n, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", pid)); err != nil || n != ns {
			continue
		}
		base := fmt.Sprintf("/proc/%d", pid)
		use := ""
		for _, l := range []string{"cwd", "root"} {
			if on(base + "/" + l) {
				use = l
			}
		}
		if fds, err := os.ReadDir(base + "/fd"); err == nil && use == "" {
			for _, f := range fds {
				if link := base + "/fd/" + f.Name(); on(link) {
					t, _ := os.Readlink(link)
					use = "open file " + t
					break
				}
			}
		}
		if use == "" {
			use = mapped(base+"/maps", under)
		}
		if use != "" {
			comm, _ := os.ReadFile(base + "/comm")
			out = append(out, Blocker{PID: pid, Comm: strings.TrimSpace(string(comm)), Use: use})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

func mapped(maps string, under func(string) bool) string {
	f, err := os.Open(maps)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if i := strings.Index(sc.Text(), "/"); i >= 0 {
			if p := strings.TrimSuffix(sc.Text()[i:], " (deleted)"); under(p) {
				return "mapped file " + p
			}
		}
	}
	return ""
}
