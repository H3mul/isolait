package daemon

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/H3mul/isolait/internal/held"
	"github.com/H3mul/isolait/internal/mountcheck"
	"github.com/H3mul/isolait/internal/mounts"
	"github.com/H3mul/isolait/internal/plan"
	"github.com/H3mul/isolait/internal/sandbox"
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
}

func (e *BusyError) Error() string {
	var parts []string
	for i, b := range e.Blockers {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("and %d more", len(e.Blockers)-5))
			break
		}
		parts = append(parts, fmt.Sprintf("%s (pid %d, %s)", b.Comm, b.PID, b.Use))
	}
	return fmt.Sprintf("%s is in use by %s; stop them or use --force", e.Name, strings.Join(parts, ", "))
}

// Add mounts src as /workspaces/<name> (named after the directory when name is empty).
func (h *hotMounts) Add(src, name string, ro bool, hold Hold) (MountInfo, error) {
	return h.add(src, name, ro, hold, h.deny)
}

func (h *hotMounts) add(src, name string, ro bool, hold Hold, deny *mounts.DenyList) (MountInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if name == "" {
		name = mounts.NameFor(src)
	}
	if !mounts.ValidName(name) {
		return MountInfo{}, fmt.Errorf("invalid mount name %q: use letters, digits, '.', '_' and '-' (at most 64, starting with a letter or digit)", name)
	}
	dst := sandbox.Workspaces + "/" + name
	for _, e := range h.plan.Entries() {
		if e.Dst == dst {
			return MountInfo{}, fmt.Errorf("a mount named %q already exists (%s); choose another name with --as", name, e.Src)
		}
	}
	h.restore()
	layers, holdNotes := h.takeHold(dst, src, ro, hold)
	m, err := mounts.MountWorkspace(h.stage, name, src, ro, h.empty, deny, h.guardOf(hold), layers...)
	if err != nil {
		h.dropHold(dst)
		return MountInfo{}, err
	}
	real, _ := filepath.EvalSymlinks(src)
	if _, err := h.record(name, real, ro, m); err != nil {
		h.detach(name)
		h.forget(dst)
		return MountInfo{}, err
	}
	if err := h.checkHeld(dst); err != nil {
		h.detach(name)
		h.forget(dst)
		return MountInfo{}, err
	}
	if err := h.verify(); err != nil {
		h.detach(name)
		h.forget(dst)
		return MountInfo{}, fmt.Errorf("the sandbox's mounts do not match the plan after mounting %s; rolled back: %w", name, err)
	}
	mode := "rw"
	if ro {
		mode = "ro"
	}
	return MountInfo{Path: dst, Src: real, Mode: mode, Notes: append(holdNotes, m.Notes...)}, nil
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
	ns, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", ref))
	if err != nil {
		return nil
	}
	under := func(p string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }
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
			if t, err := os.Readlink(base + "/" + l); err == nil && under(t) {
				use = l
			}
		}
		if fds, err := os.ReadDir(base + "/fd"); err == nil && use == "" {
			for _, f := range fds {
				if t, err := os.Readlink(base + "/fd/" + f.Name()); err == nil && under(t) {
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
