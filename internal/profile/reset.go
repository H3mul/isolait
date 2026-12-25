package profile

import (
	"fmt"
	"os"
	"path/filepath"
)

// Reset empties a live home except the keep paths (relative to the home), forgets its manifest, and seeds it again
// from the declared part. The caller refuses while a session uses the profile. Kept paths are moved aside and back,
// so they keep their content and mode; a kept path that does not exist is ignored.
func Reset(home, manifestPath string, keep []string, base map[string][]byte, chain []Source, pol Policy) ([]string, error) {
	var rels []string
	for _, k := range keep {
		rel, err := CleanRel(k)
		if err != nil {
			return nil, err
		}
		rels = append(rels, rel)
	}
	aside, err := os.MkdirTemp(filepath.Dir(home), ".reset-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(aside)
	var kept []string
	for _, rel := range rels {
		src := filepath.Join(home, rel)
		if _, err := os.Lstat(src); err != nil {
			continue
		}
		if err := CheckNoLinks(home, rel); err != nil {
			return nil, fmt.Errorf("keeping %s: %w", rel, err)
		}
		dst := filepath.Join(aside, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return nil, err
		}
		if err := os.Rename(src, dst); err != nil {
			return nil, fmt.Errorf("keeping %s: %w", rel, err)
		}
		kept = append(kept, rel)
	}
	if err := os.RemoveAll(home); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, err
	}
	for _, rel := range kept {
		dst := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return nil, err
		}
		if err := os.Rename(filepath.Join(aside, rel), dst); err != nil {
			return nil, fmt.Errorf("restoring %s: %w", rel, err)
		}
	}
	if err := os.Remove(manifestPath); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	warn, err := seed(home, manifestPath, base, chain, pol, kept)
	return warn, err
}
