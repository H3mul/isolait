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
	"sort"
)

// Caps on what a declared home may contribute (the same as skeleton seeding): a declared file is a small config file.
const (
	maxFile  = 1 << 20
	maxTotal = 8 << 20
)

// Entry is one file of a declared home: its content, its mode (sanitised: the world-writable bit is dropped) and,
// for a link, the resolved host path the content was copied from.
type Entry struct {
	Data    []byte
	Mode    fs.FileMode
	LinkSrc string
}

// Applied is what the manifest records for one managed path: the sha256 of the declared content last applied.
type Applied struct {
	SHA256  string            `json:"sha256,omitempty"`
	LinkSrc string            `json:"link_src,omitempty"` // a link: the host path its content was copied from
	Keys    map[string]string `json:"keys,omitempty"`     // a merge-json file: the sha256 of each managed key's value
}

// Manifest is the record of what was last applied from the declared part, per path relative to the home.
// Its presence means the live home has been seeded; a start never seeds it again.
type Manifest struct {
	Version     int                `json:"version"`
	Files       map[string]Applied `json:"files"`
	Fingerprint string             `json:"fingerprint,omitempty"` // of the declared side when it was last applied (see Fingerprint)
}

// Declared reads the declared part of a chain (lowest first; a later layer overrides an earlier one) into a map
// from path relative to the home. Inside a layer: the files of home/, then its symlinks (resolved), then its
// [[link]] entries (resolved). Symlinks are followed only through Policy: a link is resolved here, which is what
// push does; a seeded home never reads it again.
func Declared(chain []Source, pol Policy) (map[string]Entry, []string, error) {
	if err := pol.checkAllow(); err != nil {
		return nil, nil, err
	}
	out := map[string]Entry{}
	r := &reader{pol: pol}
	for _, src := range chain {
		root := filepath.Join(src.Dir, "home")
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if p == root && errors.Is(err, fs.ErrNotExist) {
					return nil // a profile without a home/ tree
				}
				return err
			}
			rel, _ := filepath.Rel(root, p)
			switch {
			case d.IsDir():
				return nil
			case d.Type()&fs.ModeSymlink != 0:
				return r.resolve(rel, p, out)
			case d.Type().IsRegular():
				fi, err := d.Info()
				if err != nil {
					return err
				}
				e, err := r.read(p, fi)
				if err != nil {
					return err
				}
				out[rel] = e
			}
			return nil // special files are not copied
		})
		if err != nil {
			return nil, nil, err
		}
		for _, l := range src.Links {
			if err := r.resolve(l.Dst, l.Src, out); err != nil {
				return nil, nil, err
			}
		}
	}
	return out, r.warn, nil
}

// Seed writes the live home of a profile that has no manifest yet: the base files (the skeleton) and the declared
// files of the chain, creating only what is missing, so a file that exists is never overwritten. The manifest is
// written last and records the declared files it created. A home with a manifest is never seeded again: the
// declared part is read here and nowhere else. It returns warnings (for example skipped nested symlinks).
func Seed(home, manifestPath string, base map[string][]byte, chain []Source, pol Policy) ([]string, error) {
	return seed(home, manifestPath, base, chain, pol, nil)
}

// seed is Seed; what exists at or below the kept paths (reset --keep) is left alone and recorded as if the declared
// content had been applied, so that it reads as a live edit afterwards, not as a conflict.
func seed(home, manifestPath string, base map[string][]byte, chain []Source, pol Policy, kept []string) ([]string, error) {
	if _, err := os.Lstat(manifestPath); err == nil {
		return nil, nil
	}
	declared, warn, err := Declared(chain, pol)
	if err != nil {
		return nil, err
	}
	for rel, b := range base {
		if _, ok := declared[rel]; ok {
			continue // the declared file wins over the skeleton
		}
		if _, err := writeMissing(home, rel, Entry{Data: b, Mode: 0o644}); err != nil {
			return nil, err
		}
	}
	merged := map[string]bool{}
	for _, src := range chain {
		for _, mg := range src.Merges {
			merged[mg.Path] = true
		}
	}
	m := Manifest{Version: 1, Files: map[string]Applied{}}
	for rel, e := range declared {
		if merged[rel] { // a merge-json file is created with only its managed keys, below
			continue
		}
		created, err := writeMissing(home, rel, e)
		if err != nil {
			return nil, err
		}
		if created || under(rel, kept) {
			m.Files[rel] = Applied{SHA256: Sum(e.Data), LinkSrc: e.LinkSrc}
		}
	}
	for _, src := range chain {
		for _, mg := range src.Merges {
			e, ok := declared[mg.Path]
			if !ok {
				return nil, fmt.Errorf("merge %s: no such file in the declared part", mg.Path)
			}
			managed, err := mergedKeys(mg, e.Data)
			if err != nil {
				return nil, err
			}
			if _, err := os.Lstat(filepath.Join(home, mg.Path)); err == nil && under(mg.Path, kept) {
				a := Applied{Keys: map[string]string{}}
				for k, v := range managed {
					a.Keys[k] = canonHash(v)
				}
				m.Files[mg.Path] = a
				continue
			}
			a, err := applyMerge(home, mg, managed)
			if errors.Is(err, errNotComparable) {
				warn = append(warn, fmt.Sprintf("merge %s: kept as it is: %v", mg.Path, err))
				continue
			}
			if err != nil {
				return nil, err
			}
			m.Files[mg.Path] = a
		}
	}
	if m.Fingerprint, err = Fingerprint(chain); err != nil {
		return nil, err
	}
	return warn, WriteManifest(manifestPath, m)
}

// Sum is the hex sha256 of data, as recorded in the manifest.
func Sum(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// writeMissing creates home/rel with f unless something exists there; it reports whether it created the file.
func writeMissing(home, rel string, f Entry) (bool, error) {
	if err := CheckNoLinks(home, rel); err != nil {
		return false, err
	}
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

// Links lists the linked files a manifest records, as "path <- host path", sorted.
func Links(m Manifest) []string {
	var out []string
	for rel, a := range m.Files {
		if a.LinkSrc != "" {
			out = append(out, rel+" <- "+a.LinkSrc)
		}
	}
	sort.Strings(out)
	return out
}
