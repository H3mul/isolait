package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/trust"
	toml "github.com/pelletier/go-toml/v2"
)

// SavedName is the file beside the policy file that isolait writes itself, for `--save`. It wins over the policy file.
const SavedName = "saved"

// Mount is one entry of `mounts`: a directory that a session has beside its own.
type Mount struct {
	Path string `toml:"path" json:"path"`
	RO   bool   `toml:"ro" json:"ro,omitempty"`
	As   string `toml:"as" json:"as,omitempty"`
}

// Saved is the content of the file. Of the Layer it uses only the keys in lines.
type Saved struct {
	Path string `toml:"path"`
	Layer
	Without Without `toml:"without"`
}

// Without names what another file opens and the user closed with --save.
type Without struct {
	Ports     []any    `toml:"ports"`
	Mounts    []string `toml:"mounts"`
	GuardOpen []string `toml:"guard_open"`
}

// PortNumbers are the ports of a `ports` list: numbers, and ranges as `allow port` takes them.
func PortNumbers(list []any) ([]int, error) {
	var out []int
	for _, e := range list {
		ps, err := netd.ParsePorts(fmt.Sprint(e))
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			out = append(out, int(p))
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// PortList is the opposite of PortNumbers: three or more ports in a row become a range.
func PortList(ports []int) []any {
	ports = slices.Compact(slices.Sorted(slices.Values(ports)))
	out := []any{}
	for i := 0; i < len(ports); {
		j := i
		for j+1 < len(ports) && ports[j+1] == ports[j]+1 && j+1-i < netd.MaxGrantPorts {
			j++
		}
		if j-i < 2 {
			out = append(out, ports[i])
			i++
			continue
		}
		out = append(out, fmt.Sprintf("%d-%d", ports[i], ports[j]))
		i = j + 1
	}
	return out
}

// Line is one key as a line of TOML.
func Line(key string, v any) string {
	var b bytes.Buffer
	if err := toml.NewEncoder(&b).SetTablesInline(true).Encode(map[string]any{key: v}); err != nil {
		return "# " + key + ": " + err.Error()
	}
	return strings.TrimSpace(b.String())
}

// MountList is ms as Line prints it, without the parts that are not set.
func MountList(ms []Mount) []map[string]any {
	out := []map[string]any{}
	for _, m := range ms {
		e := map[string]any{"path": m.Path}
		if m.RO {
			e["ro"] = true
		}
		if m.As != "" {
			e["as"] = m.As
		}
		out = append(out, e)
	}
	return out
}

// Lines is what the user saved, one key a line.
func (s Saved) Lines() []string {
	var out []string
	add := func(key string, n int, v any) {
		if n > 0 {
			out = append(out, Line(key, v))
		}
	}
	if s.Egress != nil {
		add("egress", 1, *s.Egress)
	}
	add("egress_providers", len(s.EgressProviders), s.EgressProviders)
	add("egress_allow", len(s.EgressAllow), s.EgressAllow)
	add("egress_deny", len(s.EgressDeny), s.EgressDeny)
	add("ports", len(s.Ports), s.Ports)
	add("mounts", len(s.Mounts), MountList(s.Mounts))
	add("guard_open", len(s.GuardOpen), s.GuardOpen)
	add("guard_files", len(s.GuardFiles), s.GuardFiles)
	add("tool_access", len(s.ToolAccess), s.ToolAccess)
	w := map[string]any{}
	if len(s.Without.Ports) > 0 {
		w["ports"] = s.Without.Ports
	}
	if len(s.Without.Mounts) > 0 {
		w["mounts"] = s.Without.Mounts
	}
	if len(s.Without.GuardOpen) > 0 {
		w["guard_open"] = s.Without.GuardOpen
	}
	add("without", len(w), w)
	return out
}

// SavedPath is where the saved changes of the project in workdir are, and the project's real path.
func SavedPath(globalDir, workdir string) (file, real string, err error) {
	file, real, err = PolicyPath(globalDir, workdir)
	return filepath.Join(filepath.Dir(file), SavedName), real, err
}

// ReadSaved returns the saved changes of workdir, or nil when there are none.
func ReadSaved(globalDir, workdir string) (*Saved, error) {
	file, real, err := SavedPath(globalDir, workdir)
	if err != nil {
		return nil, err
	}
	data, err := readRegular(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s Saved
	if err := decode(file, data, &s); err != nil {
		return nil, fmt.Errorf("%w (isolait wrote this file; `isolait workspace saved --clear` drops it)", err)
	}
	if s.Path != real {
		return nil, fmt.Errorf("%s: key %q is %s, but the file was found for %s", file, "path", s.Path, real)
	}
	return &s, s.check(file)
}

func (s *Saved) check(src string) error {
	if _, err := PortNumbers(s.Without.Ports); err != nil {
		return fmt.Errorf("%s: key %q: %w", src, "without.ports", err)
	}
	return s.Layer.validate(src)
}

// LoadUnsaved is Load without the saved changes: what the other files of the project say.
func LoadUnsaved(p Paths, workdir string, tr *trust.Store) (Result, error) {
	return load(p, workdir, Layer{}, tr, nil)
}

// UpdateSaved changes the saved changes of workdir. Two sessions may do so at once: they take turns. What the next start
// would refuse is not written.
func UpdateSaved(p Paths, workdir string, tr *trust.Store, change func(s *Saved)) (file string, err error) {
	file, real, err := SavedPath(p.GlobalDir, workdir)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(file)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	lock, err := os.Open(dir) // the folder itself: a lock file would be one more thing beside the user's settings
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return "", err
	}
	s, err := ReadSaved(p.GlobalDir, workdir)
	if err != nil {
		return "", err
	}
	if s == nil {
		s = &Saved{}
	}
	s.Path = real
	change(s)
	lines := s.Lines()
	if len(lines) == 0 {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		return file, nil
	}
	if err := s.check(file); err != nil {
		return "", err
	}
	if _, err := load(p, workdir, Layer{}, tr, s); err != nil {
		return "", err
	}
	text := "# Written by isolait for commands with --save. See and clear it with: isolait workspace saved\n" + Line("path", real) + "\n" + strings.Join(lines, "\n") + "\n"
	return file, profile.WriteAtomic(file, []byte(text), 0o644)
}

// Grants are the parts of a configuration that commands can change in a running session.
type Grants struct {
	Level      string
	Names      []string // host names from providers
	Allow      []string
	Deny       []string
	Ports      []int
	Mounts     []Mount
	GuardOpen  []string
	GuardFiles []string
	Tools      map[string]string
}

// Grants of r, for a session without a known command.
func (r Result) Grants() (Grants, error) {
	eg, _, err := r.Egress("", func(string) (string, bool) { return "", false })
	if err != nil {
		return Grants{}, err
	}
	_, access, _, err := r.SecretTools()
	c := r.Config
	return Grants{eg.Level, eg.Names, eg.Allow, eg.Deny, c.Ports, c.Mounts, c.GuardOpen, c.GuardFiles, access}, err
}

// Policy returns the user's own settings for the project, or an empty layer.
func (r Result) Policy() Layer {
	for _, t := range r.tiers {
		if r.PolicyFile != "" && t.file == r.PolicyFile {
			return t.layer
		}
	}
	return Layer{}
}
