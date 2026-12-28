package agentenv

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/H3mul/isolait/internal/profile"
)

// Writer keeps the files of one session. They are replaced by a rename in a directory that the sandbox sees read-only.
type Writer struct {
	dir             string
	policy, refused []byte // as written last
	generation      int
}

// NewWriter creates dir, for /isolait/env, and notes, with one directory for each agent that reads instructions from
// /etc, and writes the texts.
func NewWriter(dir, notes string) (*Writer, error) {
	for f, text := range map[string]string{
		dir + "/README": Readme, dir + "/AGENTS.md": Notes, dir + "/REQUESTS.md": Requests, notes + "/claude-code/CLAUDE.md": Notes, notes + "/opencode/opencode.json": opencodeJSON,
	} {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(f, []byte(text), 0o644); err != nil {
			return nil, err
		}
	}
	return &Writer{dir: dir}, nil
}

// Update writes what changed.
func (w *Writer) Update(p Policy, d []Denied) error {
	p.Generation, p.Updated = 0, ""
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if !bytes.Equal(b, w.policy) {
		p.Generation, p.Updated = w.generation+1, time.Now().UTC().Format(time.RFC3339)
		if err := w.write("policy.json", p); err != nil {
			return err
		}
		w.generation, w.policy = p.Generation, b
	}
	if b, err = json.Marshal(d); err != nil || bytes.Equal(b, w.refused) {
		return err
	}
	if err := w.write("denied.json", d); err != nil {
		return err
	}
	w.refused = b
	return nil
}

func (w *Writer) write(name string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return profile.WriteAtomic(filepath.Join(w.dir, name), append(b, '\n'), 0o644)
}
