package profile

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// maxPull is the largest live file pull copies without --force: the declared directory is meant to be committed.
const maxPull = 1 << 20

// Pull promotes live paths (relative to the home) into the declared tree: a file is copied, a merge-json file
// contributes its managed keys, and the manifest records them as applied, so push then reads them as in sync.
// A credential-looking name, a credential location or a file over maxPull is refused unless force. A declared path that is a symlink is
// refused: writing through it would change the host file it points to. So is a path that one of the profile's own
// links manages: the link wins over home/, so the next push would overwrite the agent's edit with the host file.
func Pull(declaredHome, home, manifestPath string, merges []Merge, links []Link, paths []string, force bool) ([]string, error) {
	m, err := LoadManifest(manifestPath)
	if err != nil {
		return nil, err
	}
	var done []string
	for _, p := range paths {
		rel, err := CleanRel(p)
		if err != nil {
			return done, err
		}
		if err := pullOne(declaredHome, home, rel, merges, links, force, &m); err != nil {
			return done, err
		}
		done = append(done, rel)
	}
	return done, WriteManifest(manifestPath, m)
}

func pullOne(declaredHome, home, rel string, merges []Merge, links []Link, force bool, m *Manifest) error {
	live := filepath.Join(home, rel)
	dst := filepath.Join(declaredHome, rel)
	if err := CheckNoLinks(declaredHome, rel); err != nil {
		return fmt.Errorf("%s: %w; remove the link first (pull would write through it)", rel, err)
	}
	for _, l := range links {
		if under(rel, []string{l.Dst}) {
			return fmt.Errorf("%s comes from the [[link]] %s <- %s, which would hide the pulled file; change the source or remove the link first", rel, l.Dst, l.Src)
		}
	}
	if err := CheckNoLinks(home, rel); err != nil {
		return fmt.Errorf("%s: %w; the live home is the agent's, and a link there points at something else", rel, err)
	}
	fi, err := os.Stat(live)
	if err != nil {
		return fmt.Errorf("%s: %w", rel, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file in the live home", rel)
	}
	if !force {
		if LooksLikeCredential(filepath.Base(rel)) || credentialLocation(rel) != "" {
			return fmt.Errorf("%s looks like a credential file; pull it with --force if it is not one", rel)
		}
		if fi.Size() > maxPull {
			return fmt.Errorf("%s is larger than %d bytes; pull it with --force if it belongs in the declared part", rel, maxPull)
		}
	}
	for _, mg := range merges {
		if mg.Path == rel {
			return pullKeys(declaredHome, home, mg, fi.Size(), m)
		}
	}
	b, err := readLive(home, rel, fi.Size())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := WriteAtomic(dst, b, fi.Mode().Perm()&^0o002); err != nil {
		return err
	}
	m.Files[rel] = Applied{SHA256: Sum(b)}
	return nil
}

// pullKeys writes the managed keys of the live merge-json file into the declared one (creating it if needed).
func pullKeys(declaredHome, home string, mg Merge, limit int64, m *Manifest) error {
	if err := CheckNoLinks(declaredHome, mg.Path); err != nil {
		return err
	}
	liveObj, err := liveObject(home, mg.Path, limit)
	if err != nil {
		return err
	}
	declPath := filepath.Join(declaredHome, mg.Path)
	declObj := map[string]json.RawMessage{}
	if b, err := os.ReadFile(declPath); err == nil && len(b) > 0 {
		if err := json.Unmarshal(b, &declObj); err != nil {
			return fmt.Errorf("merge %s: the declared file is not a JSON object: %w", mg.Path, err)
		}
	}
	a := Applied{Keys: map[string]string{}}
	for _, k := range mg.Keys {
		v, ok := liveObj[k]
		if !ok {
			continue
		}
		declObj[k] = v
		a.Keys[k] = canonHash(v)
	}
	out, err := json.MarshalIndent(declObj, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(declPath), 0o755); err != nil {
		return err
	}
	if err := WriteAtomic(declPath, append(out, '\n'), 0o644); err != nil {
		return err
	}
	m.Files[mg.Path] = a
	return nil
}
