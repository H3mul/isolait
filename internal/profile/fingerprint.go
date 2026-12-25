package profile

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Fingerprint summarises the declared side of a chain without reading any content: the path, size and mtime of
// each declared file, the target of each symlink with the size and mtime of what it points to (for a directory, of
// every file in it), the same for each [[link]] source, and the size and mtime of each profile.toml. A change to any of them means the declared part
// changed since it was last pushed.
func Fingerprint(chain []Source) (string, error) {
	h := sha256.New()
	for _, src := range chain {
		if fi, err := os.Stat(filepath.Join(src.Dir, "profile.toml")); err == nil {
			fmt.Fprintf(h, "toml %d %d\n", fi.Size(), fi.ModTime().UnixNano())
		}
		root := filepath.Join(src.Dir, "home")
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // no home/ tree, or an unreadable entry: nothing to fingerprint
			}
			if d.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			if d.Type()&fs.ModeSymlink != 0 {
				target, _ := os.Readlink(p)
				fmt.Fprintf(h, "link %s -> %s\n", rel, target)
			}
			writeStat(h, rel, p)
			return nil
		})
		if err != nil {
			return "", err
		}
		for _, l := range src.Links {
			writeStat(h, "link source "+l.Dst, l.Src)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeStat(h io.Writer, label, path string) {
	fi, err := os.Stat(path)
	if err != nil {
		fmt.Fprintf(h, "%s missing\n", label)
		return
	}
	if real, err := filepath.EvalSymlinks(path); err == nil && fi.IsDir() {
		filepath.WalkDir(real, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() { // the same files resolve copies
				return nil
			}
			if fi, err := d.Info(); err == nil {
				fmt.Fprintf(h, "%s %s %d %d\n", label, strings.TrimPrefix(p, real), fi.Size(), fi.ModTime().UnixNano())
			}
			return nil
		})
		return
	}
	fmt.Fprintf(h, "%s %d %d\n", label, fi.Size(), fi.ModTime().UnixNano())
}

// OutOfDate reports whether the declared part changed since the last push, by comparing fingerprints. A profile
// that has never been seeded has nothing to push yet, so it is not out of date.
func OutOfDate(manifestPath string, chain []Source) (bool, error) {
	if !seededAt(manifestPath) {
		return false, nil
	}
	m, err := LoadManifest(manifestPath)
	if err != nil {
		return false, err
	}
	fp, err := Fingerprint(chain)
	if err != nil {
		return false, err
	}
	return m.Fingerprint != fp, nil
}
