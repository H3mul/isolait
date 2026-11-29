package profile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Caps on what a declared home may contribute (the same as skeleton seeding): a declared file is a small config file.
const (
	maxFile  = 1 << 20
	maxTotal = 8 << 20
)

// File is one file of a declared home: its content and its mode (sanitised: world-writable bits are dropped).
type File struct {
	Data []byte
	Mode fs.FileMode
}

// Applied is what the manifest records for one managed path: the sha256 of the declared content last applied.
type Applied struct {
	SHA256  string `json:"sha256"`
	LinkSrc string `json:"link_src,omitempty"` // a link: the host path its content was copied from
}

// Manifest is the record of what was last applied from the declared part, per path relative to the home.
// Its presence means the live home has been seeded; a start never seeds it again.
type Manifest struct {
	Version int                `json:"version"`
	Files   map[string]Applied `json:"files"`
}

// Declared reads the declared files of a chain (lowest first; a later layer overrides an earlier one) into a map
// from path relative to the home. Symlinks and special files are not followed: links are resolved by push.
func Declared(chain []Source) (map[string]File, error) {
	out := map[string]File{}
	var total int64
	for _, src := range chain {
		root := filepath.Join(src.Dir, "home")
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if p == root && errors.Is(err, fs.ErrNotExist) {
					return nil // a profile without a home/ tree
				}
				return err
			}
			if d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			if fi.Size() > maxFile {
				return fmt.Errorf("%s is larger than %d bytes; declared files are small config files", p, maxFile)
			}
			if total += fi.Size(); total > maxTotal {
				return fmt.Errorf("the declared home of %s is larger than %d bytes", src.Dir, maxTotal)
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			out[rel] = File{Data: b, Mode: fi.Mode().Perm() &^ 0o002}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Seed writes the live home of a profile that has no manifest yet: the base files (the skeleton) and the declared
// files of the chain, creating only what is missing, so a file that exists is never overwritten. The manifest is
// written last and records the declared files it created. A home with a manifest is never seeded again: the
// declared part is read here and nowhere else.
func Seed(home, manifestPath string, base map[string][]byte, chain []Source) error {
	if _, err := os.Lstat(manifestPath); err == nil {
		return nil
	}
	declared, err := Declared(chain)
	if err != nil {
		return err
	}
	for rel, b := range base {
		if _, ok := declared[rel]; ok {
			continue // the declared file wins over the skeleton
		}
		if _, err := writeMissing(home, rel, File{Data: b, Mode: 0o644}); err != nil {
			return err
		}
	}
	m := Manifest{Version: 1, Files: map[string]Applied{}}
	for rel, f := range declared {
		created, err := writeMissing(home, rel, f)
		if err != nil {
			return err
		}
		if created {
			m.Files[rel] = Applied{SHA256: Sum(f.Data)}
		}
	}
	return WriteManifest(manifestPath, m)
}

// Sum is the hex sha256 of data, as recorded in the manifest.
func Sum(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// writeMissing creates home/rel with f unless something exists there; it reports whether it created the file.
func writeMissing(home, rel string, f File) (bool, error) {
	dst := filepath.Join(home, rel)
	if _, err := os.Lstat(dst); err == nil {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return false, err
	}
	return true, WriteAtomic(dst, f.Data, f.Mode)
}

// WriteAtomic writes path through a temporary file in the same directory and renames it into place, so a reader
// sees the old or the new content, never a partial file.
func WriteAtomic(path string, data []byte, mode fs.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".isolait-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op once renamed
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// LoadManifest reads the manifest; a missing one is an empty manifest.
func LoadManifest(path string) (Manifest, error) {
	m := Manifest{Version: 1, Files: map[string]Applied{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("manifest %s is corrupt: %w", path, err)
	}
	if m.Files == nil {
		m.Files = map[string]Applied{}
	}
	return m, nil
}

// WriteManifest stores the manifest atomically with mode 0600.
func WriteManifest(path string, m Manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(path, append(b, '\n'), 0o600)
}
