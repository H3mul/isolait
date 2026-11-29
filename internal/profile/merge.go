package profile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// mergedKeys returns the managed keys of a merge rule that the declared JSON file sets, and their canonical values.
func mergedKeys(m Merge, declared []byte) (map[string]json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(declared, &obj); err != nil {
		return nil, fmt.Errorf("merge %s: the declared file is not a JSON object: %w", m.Path, err)
	}
	out := map[string]json.RawMessage{}
	for _, k := range m.Keys {
		if v, ok := obj[k]; ok {
			out[k] = v
		}
	}
	return out, nil
}

// applyMerge writes the managed keys into the live file home/m.Path. A missing live file is created with only
// those keys; an existing one keeps its other keys. It returns the per-key hashes the manifest records.
func applyMerge(home string, m Merge, managed map[string]json.RawMessage) (Applied, error) {
	if err := CheckNoLinks(home, m.Path); err != nil {
		return Applied{}, err
	}
	path := filepath.Join(home, m.Path)
	obj := map[string]json.RawMessage{}
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(bytes.TrimSpace(b)) > 0 {
			if err := json.Unmarshal(b, &obj); err != nil {
				return Applied{}, fmt.Errorf("merge %s: the live file is not a JSON object: %w", m.Path, err)
			}
		}
	case os.IsNotExist(err):
	default:
		return Applied{}, err
	}
	a := Applied{Keys: map[string]string{}}
	for k, v := range managed {
		obj[k] = v
		canon, err := json.Marshal(v) // compact: the hash ignores formatting
		if err != nil {
			return Applied{}, err
		}
		a.Keys[k] = Sum(canon)
	}
	out, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return Applied{}, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return Applied{}, err
	}
	return a, WriteAtomic(path, append(out, '\n'), 0o644)
}
