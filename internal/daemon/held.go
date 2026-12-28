package daemon

import (
	"fmt"
	"path/filepath"

	"github.com/H3mul/isolait/internal/held"
	"github.com/H3mul/isolait/internal/mounts"
	"github.com/H3mul/isolait/internal/plan"
	"golang.org/x/sys/unix"
)

// takeHold prepares the layers for the folders of the workspace dst. What cannot be held is said, never silently
// writable. A folder in guard_open is not held; what an earlier session left in its layer is copied to the host now.
func (h *hotMounts) takeHold(dst, src string, ro bool, hold Hold) (layers []mounts.Hold, notes []string) {
	if h.asked == nil {
		h.asked = map[string]Hold{}
	}
	hold.ro = ro
	h.asked[dst] = hold
	if ro || hold.Dir == "" || len(hold.Folders) == 0 {
		return nil, nil
	}
	none := func(rel, why string) { notes = append(notes, mounts.NotHeld(src, rel, why)) }
	set, err := held.Open(hold.Dir, h.id)
	if err != nil {
		for _, f := range hold.Folders {
			none(f, err.Error())
		}
		return nil, notes
	}
	h.hold[dst] = set
	if set.Temporary {
		notes = append(notes, "another session in "+src+" has the held folders: what this one writes there is deleted when it ends")
	}
	open := map[string]bool{}
	for _, p := range h.guardOf(hold).Open {
		open[filepath.Clean(p)] = true
	}
	for _, f := range hold.Folders {
		if open[f] {
			if n, err := h.copyOut(set, src, f); err != nil {
				notes = append(notes, fmt.Sprintf("what earlier sessions wrote into %s could not be copied to the host: %v", filepath.Join(src, f), err))
			} else if !n.Empty() {
				notes = append(notes, fmt.Sprintf("copied what earlier sessions wrote into %s to the host (guard_open): %s", filepath.Join(src, f), planText(n)))
			}
			h.opened[dst+"/"+f] = true
			h.folder[dst+"/"+f] = f
			continue
		}
		l, err := set.Layer(f)
		if err != nil {
			none(f, err.Error())
			continue
		}
		layers = append(layers, mounts.Hold{Rel: f, Layer: l})
		h.folder[dst+"/"+f] = f
	}
	return layers, notes
}

func planText(p held.Plan) string {
	return fmt.Sprintf("%d added, %d replaced, %d deleted", p.Added, p.Replaced, p.Deleted)
}

func (h *hotMounts) copyOut(set *held.Set, src, rel string) (held.Plan, error) {
	root, err := mounts.OpenSource(src)
	if err != nil {
		return held.Plan{}, err
	}
	defer unix.Close(root)
	return apply(set, root, rel)
}

// apply copies the layer for rel to the workspace open at root and deletes it.
func apply(set *held.Set, root int, rel string) (held.Plan, error) {
	lower, err := mounts.OpenIn(root, rel, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return held.Plan{}, err
	}
	defer unix.Close(lower)
	p, err := set.Apply(rel, lower)
	if err != nil {
		return p, err
	}
	return p, set.Drop(rel)
}

func coverHeld(set *held.Set, root int, rel string) error {
	l, err := set.Layer(rel)
	if err != nil {
		return err
	}
	return mounts.Overlay(root, rel, l)
}

// dropHold gives back the layers of the workspace dst.
func (h *hotMounts) dropHold(dst string) {
	if set := h.hold[dst]; set != nil {
		set.Close()
		delete(h.hold, dst)
	}
	for p := range h.folder {
		if filepath.Join(dst, h.folder[p]) == p {
			delete(h.folder, p)
		}
	}
}

func (h *hotMounts) releaseHold() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for dst := range h.hold {
		h.dropHold(dst)
	}
}

// remake creates the held folder dst on the host when it is gone.
func (h *hotMounts) remake(dst string) {
	ws, rel, ok := h.split(dst)
	if !ok {
		return
	}
	if root, err := h.root(ws.Dst); err == nil {
		defer unix.Close(root)
		if dir, err := mounts.OpenIn(root, filepath.Dir(rel), unix.O_PATH|unix.O_DIRECTORY); err == nil {
			unix.Mkdirat(dir, filepath.Base(rel), 0o755)
			unix.Close(dir)
		}
	}
}

func (h *hotMounts) busy(dst string, force bool) error {
	if !force {
		if b := Blockers(h.box.ChildPID, dst); len(b) > 0 {
			return &BusyError{Name: dst, Blockers: b}
		}
	}
	return nil
}

// letOut copies what is held in a folder to the host and makes the folder the host's own again. Without agreement, or
// when the layer changed since the user agreed, it only returns what would happen.
func (h *hotMounts) letOut(ws plan.Entry, rel string, e plan.Entry, agreed string, force bool) (WriteChange, error) {
	c := WriteChange{Path: e.Dst, Held: true}
	set := h.hold[ws.Dst]
	look := func() (held.Plan, error) { // the host's folder below the layer: the layer hides it in the stage
		root, err := mounts.OpenSource(ws.Src)
		if err != nil {
			return held.Plan{}, err
		}
		defer unix.Close(root)
		lower, err := mounts.OpenIn(root, rel, unix.O_PATH|unix.O_DIRECTORY)
		if err != nil {
			return held.Plan{}, err
		}
		defer unix.Close(lower)
		return set.Look(rel, lower)
	}
	p, err := look()
	if err != nil {
		return c, err
	}
	if p.ID != agreed {
		c.Ask, c.Busy = &p, h.busy(e.Dst, false) != nil
		return c, nil
	}
	if err := h.busy(e.Dst, force); err != nil {
		return c, err
	}
	if err := h.uncover(e.Dst); err != nil {
		h.plan.Add(e)
		return c, fmt.Errorf("letting out %s: %w", e.Dst, err)
	}
	back := func() {
		if err := h.cover(e); err != nil {
			h.lost = append(h.lost, e)
		}
	}
	if err := h.verify(); err != nil {
		back()
		return c, fmt.Errorf("the sandbox's mounts do not match the plan after letting out %s; rolled back: %w", e.Dst, err)
	}
	// the layer is no longer mounted, so what is copied is what the user saw
	now, err := look()
	if err == nil && now.ID != agreed {
		back()
		c.Ask = &now
		return c, nil
	}
	root, err := h.root(ws.Dst)
	if err == nil {
		p, err = apply(set, root, rel)
		unix.Close(root)
	}
	if err != nil {
		back()
		return c, fmt.Errorf("copying %s to the host failed; it is held again, and trying again finishes the copy: %w", e.Dst, err)
	}
	h.opened[e.Dst] = true
	c.Done = &p
	return c, nil
}

// holdAgain puts an empty layer on a folder that was let out.
func (h *hotMounts) holdAgain(ws plan.Entry, rel string, force bool) (WriteChange, error) {
	dst := ws.Dst + "/" + rel
	c := WriteChange{Path: dst, Held: true}
	for _, e := range h.plan.Entries() {
		if e.Dst == dst {
			return c, fmt.Errorf("%s is held already", dst)
		}
	}
	if err := h.busy(dst, force); err != nil {
		return c, err
	}
	e := plan.Entry{Kind: plan.Held, Src: filepath.Join(ws.Src, rel), Dst: dst}
	if err := h.cover(e); err != nil {
		return c, fmt.Errorf("holding %s: %w", dst, err)
	}
	if err := h.verify(); err != nil {
		h.uncover(dst)
		return c, fmt.Errorf("the sandbox's mounts do not match the plan after holding %s; rolled back: %w", dst, err)
	}
	delete(h.opened, dst)
	return c, nil
}
