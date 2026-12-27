package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	toml "github.com/pelletier/go-toml/v2"
)

// PolicyDir is the directory below the global one that holds the user's policy files, one per project.
const PolicyDir = "workspaces"

// PolicyPath returns where the policy file of workdir is (whether or not it exists) and workdir's real path. The file
// lies in the global config directory, which can never be mounted into a sandbox. Its folder is named after the
// directory and a hash of the real path, so finding it takes one look and the folder is still readable.
func PolicyPath(globalDir, workdir string) (file, real string, err error) {
	if real, err = filepath.Abs(workdir); err != nil {
		return "", "", err
	}
	if real, err = filepath.EvalSymlinks(real); err != nil {
		return "", "", err
	}
	return filepath.Join(globalDir, PolicyDir, ProjectID(real), FileName), real, nil
}

// ProjectID names the folder that belongs to the project at the real path real, here and in the state directory.
func ProjectID(real string) string {
	sum := sha256.Sum256([]byte(real))
	name := filepath.Base(real)
	name = name[:min(len(name), 64)] // a folder name is limited to 255 bytes
	return name + "-" + hex.EncodeToString(sum[:4])
}

// ParsePolicy decodes the policy file src of the directory real. It needs no trust step, because no repository can
// write there, and it may set all but the global-only keys. Its path must name real exactly.
func ParsePolicy(src, real string, data []byte) (Layer, error) {
	var pf struct {
		Path *string `toml:"path"`
		Layer
	}
	if err := decode(src, data, &pf); err != nil {
		return Layer{}, err
	}
	switch {
	case pf.Path == nil:
		return Layer{}, fmt.Errorf("%s: key %q is missing: it names the directory the file is for (%s)", src, "path", real)
	case *pf.Path != real:
		return Layer{}, fmt.Errorf("%s: key %q is %s, but the file was found for %s", src, "path", *pf.Path, real)
	}
	var top map[string]any
	if err := toml.Unmarshal(data, &top); err != nil {
		return Layer{}, fmt.Errorf("%s: %w", src, err)
	}
	if err := refuseGlobalOnly(src, top); err != nil {
		return Layer{}, err
	}
	return pf.Layer, pf.Layer.validate(src)
}

// readPolicy returns the policy of workdir and its file, or nil when there is none.
func readPolicy(globalDir, workdir string) (*Layer, string, error) {
	file, real, err := PolicyPath(globalDir, workdir)
	if err != nil {
		return nil, "", err
	}
	data, err := readRegular(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	l, err := ParsePolicy(file, real, data)
	if err != nil {
		return nil, "", err
	}
	return &l, file, nil
}

// PolicyFile is one policy file as `isolait workspace list` shows it.
type PolicyFile struct {
	File  string
	Path  string // the project it names, or "" when the file cannot be read
	State string // "ok", "missing" (the directory is gone), or why the file is never used
}

// Policies lists the policy files and the saved changes beside them, in the order of their folders.
func Policies(globalDir string) ([]PolicyFile, error) {
	dirs, err := os.ReadDir(filepath.Join(globalDir, PolicyDir))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var out []PolicyFile
	var paths []string
	for _, d := range dirs {
		for _, name := range []string{FileName, SavedName} {
			paths = append(paths, filepath.Join(globalDir, PolicyDir, d.Name(), name))
		}
	}
	for _, path := range paths {
		f := PolicyFile{File: path, State: "ok"}
		data, err := readRegular(f.File)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		var head struct {
			Path string `toml:"path"`
		}
		if err == nil {
			err = toml.Unmarshal(data, &head)
		}
		f.Path = head.Path
		if err != nil {
			f.State = "unreadable"
		} else if want, real, err := PolicyPath(globalDir, head.Path); errors.Is(err, os.ErrNotExist) {
			f.State = "missing"
		} else if err != nil || real != head.Path || filepath.Dir(want) != filepath.Dir(f.File) {
			f.State = "never used: the folder or the path does not match"
		}
		out = append(out, f)
	}
	return out, nil
}
