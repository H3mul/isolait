package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/H3mul/isolait/internal/ctl"
	"github.com/H3mul/isolait/internal/held"
	"github.com/H3mul/isolait/internal/mountcheck"
	"github.com/H3mul/isolait/internal/mounts"
	"github.com/H3mul/isolait/internal/plan"
	"github.com/H3mul/isolait/internal/sandbox"
	"github.com/H3mul/isolait/internal/session"
	"golang.org/x/sys/unix"
)

// GuardStatus lists the workspace guard's paths, as seen in the sandbox.
type GuardStatus struct {
	Guarded []string `json:"guarded"`           // read-only
	Opened  []string `json:"opened,omitempty"`  // left or made writable by the user
	Held    []string `json:"held,omitempty"`    // folders whose content stays in the sandbox
	Missing []string `json:"missing,omitempty"` // was guarded and is not now: gone, or it could not be mounted again
}

func (h *hotMounts) status() GuardStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := GuardStatus{Guarded: []string{}}
	for _, e := range h.plan.Entries() {
		if e.Kind == plan.Guard && e.RO {
			st.Guarded = append(st.Guarded, e.Dst)
		}
		if e.Kind == plan.Held {
			st.Held = append(st.Held, e.Dst)
		}
	}
	for p := range h.opened {
		st.Opened = append(st.Opened, p)
	}
	for _, e := range h.lost {
		if e.RO || e.Kind == plan.Held {
			st.Missing = append(st.Missing, e.Dst)
		}
	}
	sort.Strings(st.Opened)
	return st
}

// record adds the workspace and its layers to the plan and remembers what guard_open left writable.
func (h *hotMounts) record(name, src string, ro bool, m mounts.Mounted) (dst string, err error) {
	if dst, err = sandbox.AddWorkspace(h.plan, name, src, ro, m.Layers); err != nil {
		return "", err
	}
	for _, p := range m.Opened {
		h.opened[dst+"/"+p] = true
	}
	return dst, nil
}

// forget drops everything known about the workspace dst.
func (h *hotMounts) forget(dst string) {
	h.plan.RemoveTree(dst)
	h.clear(dst)
	h.dropHold(dst)
	delete(h.asked, dst)
}

// clear drops what was opened, let out and lost in the workspace dst.
func (h *hotMounts) clear(dst string) {
	for p := range h.opened {
		if strings.HasPrefix(p, dst+"/") {
			delete(h.opened, p)
		}
	}
	var keep []plan.Entry
	for _, e := range h.lost {
		if !strings.HasPrefix(e.Dst, dst+"/") {
			keep = append(keep, e)
		}
	}
	h.lost = keep
	for p := range h.folder {
		if filepath.Join(dst, h.folder[p]) == p {
			delete(h.folder, p)
		}
	}
}

// split returns the workspace entry that the sandbox path p lies in and p relative to it.
func (h *hotMounts) split(p string) (plan.Entry, string, bool) {
	for _, e := range h.plan.Entries() {
		if rel, ok := strings.CutPrefix(p, e.Dst+"/"); ok && e.Kind == plan.Workspace {
			return e, rel, true
		}
	}
	return plan.Entry{}, "", false
}

// find resolves what the user typed: a path in the sandbox, or one relative to the starting directory.
func (h *hotMounts) find(p string) (ws plan.Entry, rel string, err error) {
	if !path.IsAbs(p) {
		p = h.start + "/" + p
	}
	ws, rel, ok := h.split(path.Clean(p))
	if !ok {
		return ws, "", fmt.Errorf("%s is not a path inside a mounted directory: give it as %s/<name>/<path>, or relative to %s", p, sandbox.Workspaces, h.start)
	}
	return ws, rel, nil
}

// root opens the workspace dst on the stage.
func (h *hotMounts) root(dst string) (int, error) {
	return unix.Open(h.stage+strings.TrimPrefix(dst, sandbox.Workspaces), unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

// cover puts the layer e back or in place.
func (h *hotMounts) cover(e plan.Entry) error {
	ws, rel, ok := h.split(e.Dst)
	if !ok {
		return fmt.Errorf("%s is not mounted", e.Dst)
	}
	root, err := h.root(ws.Dst)
	if err != nil {
		return err
	}
	defer unix.Close(root)
	switch e.Kind {
	case plan.Mask:
		err = mounts.CoverWith(root, rel, e.Src)
	case plan.Held:
		if set := h.hold[ws.Dst]; set == nil {
			err = fmt.Errorf("%s has no layers", ws.Dst)
		} else {
			err = coverHeld(set, root, rel)
		}
	default:
		err = mounts.Cover(root, rel, e.RO)
	}
	if err != nil {
		return err
	}
	return h.plan.Add(e)
}

// uncover removes the topmost layer on the sandbox path dst and its plan entry.
func (h *hotMounts) uncover(dst string) error {
	ws, rel, ok := h.split(dst)
	if !ok {
		return fmt.Errorf("%s is not mounted", dst)
	}
	root, err := h.root(ws.Dst)
	if err != nil {
		return err
	}
	defer unix.Close(root)
	h.plan.Remove(dst)
	return mounts.Uncover(root, rel)
}

// guarded returns the planned layers by path: true for a read-only one, false for a directory that is only pinned.
func (h *hotMounts) guarded() map[string]bool {
	out := map[string]bool{}
	for _, e := range h.plan.Entries() {
		if e.Kind == plan.Guard || e.Kind == plan.Mask {
			out[e.Dst] = e.RO
		}
	}
	return out
}

// WriteChange answers a request to open or guard a path.
type WriteChange struct {
	Path string `json:"path"`           // as the sandbox sees it
	Held bool   `json:"held,omitempty"` // a folder whose content was or is held

	Already bool `json:"already,omitempty"` // it was so before, and nothing was done

	Ask  *held.Plan `json:"ask,omitempty"`  // nothing was done yet: what letting the folder out does to the host
	Busy bool       `json:"busy,omitempty"` // with Ask: a process in the sandbox uses the folder, so letting it out would fail
	Done *held.Plan `json:"done,omitempty"` // what was copied
}

// OpenWrite makes one guarded path writable for the rest of the session, or lets a held folder out: that needs the ID of
// the plan the user agreed to, and is refused while a process uses the folder unless force is set.
func (h *hotMounts) OpenWrite(p, agreed string, force bool) (WriteChange, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.restore()
	ws, rel, err := h.find(p)
	if err != nil {
		return WriteChange{}, err
	}
	dst := ws.Dst + "/" + rel
	for _, e := range h.plan.Entries() {
		if e.Kind == plan.Held && e.Dst == dst {
			return h.letOut(ws, rel, e, agreed, force)
		}
		if e.Kind == plan.Held && strings.HasPrefix(dst, e.Dst+"/") {
			return WriteChange{}, fmt.Errorf("%s is held as part of %s; let that out", dst, e.Dst)
		}
	}
	dst, already, err := h.openGuarded(ws, rel)
	return WriteChange{Path: dst, Already: already, Held: h.folder[dst] != ""}, err
}

// there fails when the path rel does not exist in the workspace ws, or lies behind a symlink.
func (h *hotMounts) there(ws plan.Entry, rel string) error {
	root, err := h.root(ws.Dst)
	if err != nil {
		return err
	}
	defer unix.Close(root)
	fd, err := mounts.OpenIn(root, rel, unix.O_PATH)
	if err == nil {
		unix.Close(fd)
	}
	return notThere(ws.Dst+"/"+rel, err)
}

func notThere(dst string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR):
		return fmt.Errorf("%s does not exist", dst)
	case errors.Is(err, unix.ELOOP):
		return fmt.Errorf("%s is or lies behind a symlink, which isolait does not follow", dst)
	}
	return fmt.Errorf("guarding %s: %w", dst, err)
}

// openGuarded removes the read-only layer on one guarded path. already says that there was none.
func (h *hotMounts) openGuarded(ws plan.Entry, rel string) (_ string, already bool, err error) {
	dst := ws.Dst + "/" + rel
	g := h.guarded()
	ro, layered := g[dst]
	above := ""
	for _, d := range mounts.Parents(rel) {
		if g[ws.Dst+"/"+d] {
			above = ws.Dst + "/" + d
		}
	}
	switch {
	case rel == ".isolait" || strings.HasPrefix(rel, ".isolait/"):
		return "", false, fmt.Errorf("%s is isolait's own directory and stays hidden", dst)
	case rel == ".git" || (layered && !ro):
		return "", false, fmt.Errorf("%s cannot be opened as a whole; name one of the guarded paths `isolait status` lists", dst)
	case !layered && above != "":
		return "", false, fmt.Errorf("%s is guarded as part of %s; open that", dst, above)
	case ws.RO:
		return "", false, fmt.Errorf("%s is mounted read-only as a whole; make it writable with: isolait mount --rw %s", ws.Dst, ws.Src)
	case !layered:
		return dst, true, h.there(ws, rel)
	}
	var e plan.Entry
	for _, x := range h.plan.Entries() {
		if x.Dst == dst {
			e = x
		}
	}
	if err := h.uncover(dst); err != nil {
		h.plan.Add(e)
		return "", false, fmt.Errorf("opening %s: %w", dst, err)
	}
	if err := h.verify(); err != nil {
		if back := h.cover(e); back != nil {
			h.lost = append(h.lost, e)
		}
		return "", false, fmt.Errorf("the sandbox's mounts do not match the plan after opening %s; rolled back: %w", dst, err)
	}
	h.opened[dst] = true
	h.changeAsk(ws.Dst, func(a *Hold) { a.Guard = without(a.Guard, rel) })
	return dst, false, nil
}

// CloseWrite makes one existing path read-only: an opened one again, or another one. A folder that was let out is held
// again.
func (h *hotMounts) CloseWrite(p string, force bool) (WriteChange, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.restore()
	ws, rel, err := h.find(p)
	if err != nil {
		return WriteChange{}, err
	}
	if dst := ws.Dst + "/" + rel; h.folder[dst] != "" {
		return h.holdAgain(ws, rel, force)
	}
	for _, e := range h.plan.Entries() {
		if e.Kind == plan.Held && strings.HasPrefix(ws.Dst+"/"+rel, e.Dst+"/") {
			return WriteChange{}, fmt.Errorf("%s lies in the held folder %s, which does not reach the host", rel, e.Dst)
		}
	}
	dst, already, err := h.closeGuarded(ws, rel)
	return WriteChange{Path: dst, Already: already}, err
}

// closeGuarded puts a read-only layer on one path, with the layers above it that keep it in its place. already says that it
// was read-only.
func (h *hotMounts) closeGuarded(ws plan.Entry, rel string) (_ string, already bool, err error) {
	dst := ws.Dst + "/" + rel
	if rel == ".isolait" || strings.HasPrefix(rel, ".isolait/") {
		return "", false, fmt.Errorf("%s is isolait's own directory and stays hidden", dst)
	}
	if ws.RO {
		return dst, true, h.there(ws, rel)
	}
	g := h.guarded()
	for _, d := range append(mounts.Parents(rel), rel) {
		if g[ws.Dst+"/"+d] {
			return dst, true, h.there(ws, rel)
		}
	}
	if _, ok := g[dst]; ok {
		return "", false, fmt.Errorf("%s holds guarded paths and cannot be guarded as a whole; name a path in it", dst)
	}
	var added []string
	undo := func() {
		for i := len(added) - 1; i >= 0; i-- {
			h.uncover(added[i])
		}
	}
	for _, d := range append(mounts.Parents(rel), rel) {
		at := ws.Dst + "/" + d
		if _, ok := g[at]; ok {
			continue
		}
		if err := h.cover(plan.Entry{Kind: plan.Guard, Src: filepath.Join(ws.Src, d), Dst: at, RO: d == rel}); err != nil {
			undo()
			return "", false, notThere(dst, err)
		}
		added = append(added, at)
	}
	if err := h.verify(); err != nil {
		undo()
		return "", false, fmt.Errorf("the sandbox's mounts do not match the plan after guarding %s; rolled back: %w", dst, err)
	}
	delete(h.opened, dst)
	h.changeAsk(ws.Dst, func(a *Hold) { a.Guard = append(without(a.Guard, rel), rel) })
	return dst, false, nil
}

// verify compares the sandbox's mounts with the plan.
func (h *hotMounts) verify() error {
	if h.beforeVerify != nil {
		h.beforeVerify()
	}
	return mountcheck.Verify(h.box.ChildPID, h.plan)
}

// restore puts back the layers that the kernel dropped. When a file is replaced on the host (git and most editors
// write a new one and rename it into place) every layer on it is gone in the sandbox; when it is renamed, its layer goes
// with it, and the layer is removed from the new name. A path that no longer exists is tried again later. It runs
// under h.mu.
func (h *hotMounts) restore() {
	if h.closed {
		return
	}
	live, err := h.live()
	if err != nil {
		return
	}
	var gone []plan.Entry
	planned := map[string]bool{}
	for _, e := range h.plan.Entries() {
		planned[e.Dst] = true
		if (e.Kind == plan.Guard || e.Kind == plan.Mask || e.Kind == plan.Held) && !live[e.Dst] {
			gone = append(gone, e)
		}
	}
	for p := range live {
		if ws, rel, ok := h.split(p); ok && !planned[p] {
			if root, err := h.root(ws.Dst); err == nil {
				mounts.Uncover(root, rel)
				unix.Close(root)
			}
		}
	}
	if len(gone) == 0 && len(h.lost) == 0 {
		return
	}
	for _, e := range gone {
		h.plan.Remove(e.Dst)
	}
	want := append(gone, h.lost...)
	h.lost = nil
	sort.Slice(want, func(i, j int) bool { return want[i].Dst < want[j].Dst })
	for _, e := range want {
		if e.Kind == plan.Held { // the folder was deleted on the host: without one, the agent's next would be the host's
			h.remake(e.Dst)
		}
		if err := h.cover(e); err != nil {
			h.lost = append(h.lost, e)
		}
	}
	if len(gone) > 0 {
		if err := mountcheck.Verify(h.box.ChildPID, h.plan); err != nil {
			fmt.Fprintln(os.Stderr, "after a guarded file changed on the host:", err)
		}
	}
}

// live returns the sandbox paths of everything mounted below the stage.
func (h *hotMounts) live() (map[string]bool, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	table, err := mountcheck.Parse(f)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, m := range table {
		if rel, ok := strings.CutPrefix(m.Point, h.stage+"/"); ok {
			out[sandbox.Workspaces+"/"+rel] = true
		}
	}
	return out, nil
}

// watch restores layers whenever the mount table changes, until the process ends. The kernel reports a dropped mount
// but not a renamed mount point, so the table is also read every two seconds. lock is the session's: status and the
// commands read the same plan.
func (h *hotMounts) watch(lock sync.Locker) {
	fd, err := unix.Open("/proc/self/mountinfo", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, "guarded files are not watched:", err)
		return
	}
	defer unix.Close(fd)
	wait := 2000
	for {
		unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLPRI}}, wait)
		lock.Lock()
		h.mu.Lock()
		h.restore()
		closed := h.closed
		if wait = 2000; len(h.lost) > 0 {
			wait = 200 // a file that was deleted is often written again at once
		}
		h.mu.Unlock()
		lock.Unlock()
		if closed {
			return
		}
	}
}

// close stops restoring: the session is taking its mounts down.
func (h *hotMounts) close() {
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
}

// SetWrite opens (allow) or guards (deny) one path of a running session. Letting a held folder out needs agreed, the ID
// of the plan that a first call returned.
func SetWrite(base, id string, allow bool, p, agreed string, force bool) (WriteChange, error) {
	return SetWriteFor(base, id, allow, p, agreed, force, 0)
}

// SetWriteFor is SetWrite for an allow that ends after d; with 0 it has no limit.
func SetWriteFor(base, id string, allow bool, p, agreed string, force bool, d time.Duration) (WriteChange, error) {
	op, mode := "deny-write", ""
	if allow {
		op = "allow-write"
	}
	if force {
		mode = "force"
	}
	var c WriteChange
	resp, err := ctl.Call(session.SocketPath(base, id), ctl.Request{Op: op, Args: []string{p, agreed, mode, d.String()}})
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(resp.Data, &c)
}
