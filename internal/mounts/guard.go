package mounts

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/H3mul/isolait/internal/plan"
	"golang.org/x/sys/unix"
)

// The workspace guard: files of a project that the user's own tools run or obey outside the sandbox are mounted
// read-only over themselves. Every directory above such a file, up to the project's root, is mounted over itself too
// (read-write), because a mount point cannot be renamed: without that the agent would move .git away and put another
// one in its place.

// guardList is the shipped list, relative to a mount's root. What lies in .git is found by gitPaths.
var guardList = []string{
	".husky", ".githooks", ".pre-commit-config.yaml", "lefthook.yml", // git hook managers
	".vscode", ".idea", ".devcontainer", // editors
	".mcp.json", ".claude/settings.json", ".claude/settings.local.json", ".claude/hooks", // Claude Code
	"opencode.json", ".codex/config.toml", ".gemini/settings.json", // other agents
	".envrc", // direnv
}

// Guard is what the user set about guarded files. The zero value guards the shipped list.
type Guard struct {
	Files []string // guard_files: more paths to guard
	Open  []string // guard_open: paths not to guard; wins over Files and the shipped list
	Git   string   // the host's git, to read core.hooksPath; empty: not read
	Home  string   // what ~ in core.hooksPath means
}

// Hold is a folder of a workspace that gets a private layer: what is written into it goes to Layer/up and not to the
// host.
type Hold struct{ Rel, Layer string }

// Mounted is what MountWorkspace layered over a workspace.
type Mounted struct {
	Layers []plan.Entry // in mounting order; Dst is relative to the workspace's root
	Opened []string     // paths that exist and that guard_open left writable
	Notes  []string     // what could not be guarded and why
}

// OpenIn opens rel below the directory root without following any symlink and without leaving root, so nothing the
// agent puts in a project can redirect a mount.
func OpenIn(root int, rel string, flags int) (int, error) {
	return unix.Openat2(root, rel, &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
}

func existsIn(root int, rel string) bool {
	fd, err := OpenIn(root, rel, unix.O_PATH)
	if err == nil {
		unix.Close(fd)
	}
	return err == nil
}

// ignoresCase reports whether rel in upper case is the same file.
func ignoresCase(root int, rel string) bool {
	up := strings.ToUpper(rel)
	var id [2]unix.Stat_t
	for i, p := range []string{rel, up} {
		fd, err := OpenIn(root, p, unix.O_PATH)
		if err != nil {
			return false
		}
		err = unix.Fstat(fd, &id[i])
		unix.Close(fd)
		if err != nil {
			return false
		}
	}
	return up != rel && id[0].Dev == id[1].Dev && id[0].Ino == id[1].Ino
}

// Cover mounts rel over itself in the workspace open at root, read-only when ro is set.
func Cover(root int, rel string, ro bool) error {
	fd, err := OpenIn(root, rel, unix.O_PATH)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return attachAt(fd, rel, fd, rel, ro)
}

// NotHeld says that writes into the folder rel of the project src reach the host.
func NotHeld(src, rel, why string) string {
	return fmt.Sprintf("%s is not held, what the agent writes there reaches the host: %s", filepath.Join(src, rel), why)
}

// Overlay covers the folder rel in the workspace open at root with the private layer in the directory layer.
func Overlay(root int, rel, layer string) error {
	t, err := OpenIn(root, rel, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer unix.Close(t)
	opts := fmt.Sprintf("userxattr,lowerdir=/proc/self/fd/%d", t)
	for _, d := range []string{"upper", "work"} {
		fd, err := unix.Open(filepath.Join(layer, strings.TrimSuffix(d, "per")), unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		opts += fmt.Sprintf(",%sdir=/proc/self/fd/%d", d, fd) // descriptors, because a path may hold a ':' or ','
	}
	return unix.Mount("isolait-held", fmt.Sprintf("/proc/self/fd/%d", t), "overlay", unix.MS_NOSUID|unix.MS_NODEV, opts)
}

// CoverWith mounts the directory src read-only over rel in the workspace open at root.
func CoverWith(root int, rel, src string) error {
	d, err := OpenIn(root, rel, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer unix.Close(d)
	s, err := unix.Open(src, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	return attachAt(s, src, d, rel, true)
}

// Uncover removes the topmost layer on rel in the workspace open at root, with everything mounted below it.
func Uncover(root int, rel string) error {
	fd, err := OpenIn(root, rel, unix.O_PATH)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Unmount(fmt.Sprintf("/proc/self/fd/%d", fd), unix.MNT_DETACH)
}

// Parents returns the directories above rel, outermost first, without the root itself.
func Parents(rel string) []string {
	var out []string
	for d := path.Dir(rel); d != "." && d != "/"; d = path.Dir(d) {
		out = append([]string{d}, out...)
	}
	return out
}

// Under returns the entry of set that rel is or lies below, or "".
func Under(rel string, set map[string]bool) string {
	for _, p := range append(Parents(rel), rel) {
		if set[p] {
			return p
		}
	}
	return ""
}

// layers decides what to guard in the workspace open at root; src is its host path.
func (g Guard) layers(root int, src string, hold []Hold) Mounted {
	var m Mounted
	open := map[string]bool{}
	for _, p := range g.Open {
		open[path.Clean(p)] = true
	}
	// git runs without hooks when the directory is missing, but the agent could then create it
	if fd, err := OpenIn(root, ".git", unix.O_PATH|unix.O_DIRECTORY); err == nil {
		if !open[".git/hooks"] {
			unix.Mkdirat(fd, "hooks", 0o755)
		}
		unix.Close(fd)
	}
	noted := map[string]bool{}
	note := func(p, why string) {
		if !noted[p] {
			noted[p] = true
			m.Notes = append(m.Notes, fmt.Sprintf("%s is not guarded: %s", filepath.Join(src, p), why))
		}
	}
	guarded := map[string]bool{}
	for _, p := range g.candidates(root, src, note) {
		p = path.Clean(p)
		if p == ".isolait" || strings.HasPrefix(p, ".isolait/") {
			continue // hidden by its own mask
		}
		fd, err := OpenIn(root, p, unix.O_PATH)
		switch {
		case err == nil:
			unix.Close(fd)
			if open[p] {
				m.Opened = append(m.Opened, p)
			} else {
				guarded[p] = true
			}
		case errors.Is(err, unix.ELOOP):
			for _, q := range append(Parents(p), p) { // name the link itself
				if !existsIn(root, q) {
					note(q, "it is a symlink")
					break
				}
			}
		case !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR):
			note(p, err.Error())
		}
	}
	covered := make([]string, 0, len(guarded)+len(hold))
	for p := range guarded {
		covered = append(covered, p)
	}
	for _, h := range hold {
		covered = append(covered, h.Rel)
	}
	for _, p := range covered {
		if ignoresCase(root, p) { // seen on /mnt/c in WSL2: the layer covers one spelling, and the others reach the file
			m.Notes = append(m.Notes, src+" is on a drive that ignores case: another spelling (.GIT for .git) gets around the guard and the held folders; keep the project on a Linux filesystem")
			break
		}
	}
	layer := map[string]bool{} // path: read-only
	for p := range guarded {
		if dir := path.Dir(p); dir != "." && Under(dir, guarded) != "" {
			continue // read-only with the directory it is in; a layer of its own could open it again
		}
		layer[p] = true
		for _, d := range Parents(p) {
			layer[d] = false
		}
	}
	for _, h := range hold {
		why := ""
		for p := range guarded { // a guarded file stays guarded, and the layer would cover it
			if p == h.Rel || strings.HasPrefix(p, h.Rel+"/") || strings.HasPrefix(h.Rel, p+"/") {
				why = "it is, contains or lies in the guarded " + p
			}
		}
		if fd, err := OpenIn(root, h.Rel, unix.O_PATH|unix.O_DIRECTORY); err != nil {
			why = err.Error()
		} else {
			unix.Close(fd)
		}
		if why != "" {
			m.Notes = append(m.Notes, NotHeld(src, h.Rel, why))
			continue
		}
		m.Layers = append(m.Layers, plan.Entry{Kind: plan.Held, Src: filepath.Join(src, h.Rel), Dst: h.Rel})
		for _, d := range Parents(h.Rel) {
			if _, ok := layer[d]; !ok {
				layer[d] = false
			}
		}
	}
	for p, ro := range layer {
		m.Layers = append(m.Layers, plan.Entry{Kind: plan.Guard, Src: filepath.Join(src, p), Dst: p, RO: ro})
	}
	sort.Slice(m.Layers, func(i, j int) bool { return m.Layers[i].Dst < m.Layers[j].Dst }) // a directory before what is in it
	sort.Strings(m.Opened)
	m.Opened = compact(m.Opened)
	return m
}

// Candidates lists the paths that are guarded in the project open at root when they exist; src is its host path.
func (g Guard) Candidates(root int, src string) []string {
	return g.candidates(root, src, func(string, string) {})
}

func (g Guard) candidates(root int, src string, note func(p, why string)) []string {
	list := append(g.gitPaths(root, src, note), guardList...)
	return append(list, g.Files...)
}

// gitPaths lists what git runs or obeys in the repository at root: its hooks and settings, those of its submodules, and
// the files that tell git where a linked worktree's repository is.
func (g Guard) gitPaths(root int, src string, note func(p, why string)) []string {
	fd, err := OpenIn(root, ".git", unix.O_PATH)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			note(".git", "it is a symlink")
		}
		return nil
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	unix.Close(fd)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return []string{".git"} // a worktree or submodule: a file that names the repository
	}
	out := []string{".git/hooks", ".git/config", ".git/config.worktree"}
	for _, f := range out[1:] {
		switch p := g.hooksPath(root, src, f); {
		case p == ".":
			note(".", "core.hooksPath names the whole project")
		case p != "":
			out = append(out, p)
		}
	}
	for _, w := range names(root, ".git/worktrees") {
		for _, f := range []string{"commondir", "gitdir", "config.worktree"} {
			out = append(out, path.Join(".git/worktrees", w, f))
		}
	}
	return append(out, modulePaths(root, ".git/modules", 0)...)
}

// modulePaths finds the submodule repositories below dir; a submodule's name may contain slashes.
func modulePaths(root int, dir string, depth int) []string {
	if depth > 16 {
		return nil
	}
	var out []string
	for _, n := range names(root, dir) {
		p := path.Join(dir, n)
		if existsIn(root, p+"/HEAD") || existsIn(root, p+"/config") {
			out = append(out, p+"/hooks", p+"/config")
			p += "/modules"
		}
		out = append(out, modulePaths(root, p, depth+1)...)
	}
	return out
}

// names lists the directory rel, or nothing when it is not one.
func names(root int, rel string) []string {
	fd, err := OpenIn(root, rel, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), rel)
	defer f.Close()
	n, _ := f.Readdirnames(-1)
	sort.Strings(n)
	return n
}

// hooksPath returns the directory core.hooksPath names in the config file rel, relative to the project's root, or ""
// when it is not set or lies elsewhere. `git config --file` runs nothing and does not follow includes.
func (g Guard) hooksPath(root int, src, rel string) string {
	if g.Git == "" {
		return ""
	}
	fd, err := OpenIn(root, rel, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return ""
	}
	f := os.NewFile(uintptr(fd), rel)
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, g.Git, "config", "--file", "-", "--type=path", "--get", "core.hooksPath")
	cmd.Dir, cmd.Env, cmd.Stdin = "/", []string{"HOME=" + g.Home}, f
	out, err := cmd.Output()
	p := strings.TrimSuffix(string(out), "\n")
	if err != nil || p == "" {
		return ""
	}
	if filepath.IsAbs(p) {
		if p, err = filepath.Rel(src, p); err != nil {
			return ""
		}
	}
	if !filepath.IsLocal(p) {
		return "" // outside the project
	}
	return path.Clean(p)
}

func compact(s []string) []string {
	var out []string
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// attachAt mounts a non-recursive clone of the open file or directory src on the open mount point dst; the names are
// for messages only. See Attach.
func attachAt(src int, srcName string, dst int, dstName string, ro bool) error {
	tree, err := clone(src, srcName, ro)
	if err != nil {
		return err
	}
	defer syscall.Close(tree)
	if err := unix.MoveMount(tree, "", dst, "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH); err != nil {
		return fmt.Errorf("move_mount to %s: %w", dstName, err)
	}
	return nil
}
