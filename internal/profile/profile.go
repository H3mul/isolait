// Package profile owns the named home-directory setups: their names, where their declared part (user-owned,
// under the global config directory) and live part (sandbox-owned, under the state directory) live, and how
// the live home is seeded from the declared part. It depends on the standard library only, so the config
// package can use it for name validation.
package profile

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Default is the profile used when none is selected; it is created on first use.
const Default = "default"

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// ValidName reports whether name is usable as a profile name (it becomes a directory name).
func ValidName(name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("profile name %q is invalid: use 1 to 32 lowercase letters, digits, '-' or '_', starting with a letter or digit", name)
	}
	return nil
}

// DeclaredDir is the user-owned directory of a profile: profile.toml and home/ (see DeclaredHome).
func DeclaredDir(globalDir, name string) string { return filepath.Join(globalDir, "profiles", name) }

// DeclaredHome is the tree mirrored into the sandbox home when the live home is seeded.
func DeclaredHome(globalDir, name string) string {
	return filepath.Join(DeclaredDir(globalDir, name), "home")
}

// ProfileToml is the profile's settings file inside its declared directory.
func ProfileToml(globalDir, name string) string {
	return filepath.Join(DeclaredDir(globalDir, name), "profile.toml")
}

// LiveDir is the sandbox-owned directory of a profile: the live home and the manifest.
func LiveDir(stateDir, name string) string { return filepath.Join(stateDir, "profiles", name) }

// LiveHome is the persistent home mounted at the host home path.
func LiveHome(stateDir, name string) string { return filepath.Join(LiveDir(stateDir, name), "home") }

// ManifestPath records what was last applied from the declared part (see manifest.go).
func ManifestPath(stateDir, name string) string {
	return filepath.Join(LiveDir(stateDir, name), "manifest.json")
}

// Exists reports whether the profile has been created (its declared directory exists). The default profile
// is created on first use by Ensure; any other profile must be created explicitly.
func Exists(globalDir, name string) bool {
	fi, err := os.Stat(DeclaredDir(globalDir, name))
	return err == nil && fi.IsDir()
}

// Ensure makes the directories a profile needs before a session uses it: the live home (0700) and, for the
// default profile only, its declared directory. Any other profile must already exist. It is idempotent.
func Ensure(globalDir, stateDir, name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if name == Default {
		fresh := !Exists(globalDir, name)
		if err := os.MkdirAll(DeclaredHome(globalDir, name), 0o755); err != nil {
			return err
		}
		if fresh {
			if err := SeedNew(globalDir, name); err != nil {
				return err
			}
		}
	} else if !Exists(globalDir, name) {
		return fmt.Errorf("profile %q does not exist; create it with `isolait profile create %s`", name, name)
	}
	return os.MkdirAll(LiveHome(stateDir, name), 0o700)
}

// Link is a file or directory of the main home that a profile reuses (a [[link]] entry, or a symlink in home/).
// Src is an absolute host path; Dst is relative to the sandbox home. It is resolved to a copy on push.
type Link struct{ Src, Dst string }

// Merge is a [[merge]] entry: only the top-level Keys of the JSON file at Path (relative to the home) are
// managed; the rest of the live file belongs to the live home.
type Merge struct {
	Path string
	Keys []string
}

// Source is one declared layer of a profile chain: its declared directory and what its profile.toml adds.
type Source struct {
	Dir    string // the profile's declared directory (home/ is below it)
	Links  []Link
	Merges []Merge
}

// CleanRel checks that p is a path inside the home: relative, clean, not "." and not escaping with "..".
func CleanRel(p string) (string, error) {
	c := filepath.Clean(p)
	if p == "" || filepath.IsAbs(p) || c == "." || c == ".." || strings.HasPrefix(c, "../") {
		return "", fmt.Errorf("%q must be a relative path inside the home", p)
	}
	return c, nil
}

// Seeded reports whether the live home was seeded from the declared part (its manifest exists).
func Seeded(stateDir, name string) bool {
	_, err := os.Lstat(ManifestPath(stateDir, name))
	return err == nil
}

// seedProfileToml is the profile.toml a newly created profile starts with: the shipped AI-provider defaults, written
// out so they are visible and editable. Existing profiles are never rewritten with it.
const seedProfileToml = `# Egress providers this profile's sessions may reach at level tool (isolait egress providers lists the sets).
# Written when the profile was created; edit or empty the list.
egress_providers = ["anthropic", "openrouter"]
`

// SeedText is the content of a newly created profile's profile.toml.
func SeedText() []byte { return []byte(seedProfileToml) }

// SeedNew writes the seeded profile.toml into a profile's declared directory, which must exist. The caller decides
// that the profile is new; this never checks for an existing file.
func SeedNew(globalDir, name string) error {
	return WriteAtomic(ProfileToml(globalDir, name), SeedText(), 0o644)
}
