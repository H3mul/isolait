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
		if err := os.MkdirAll(DeclaredHome(globalDir, name), 0o755); err != nil {
			return err
		}
	} else if !Exists(globalDir, name) {
		return fmt.Errorf("profile %q does not exist; create it with `isolait profile create %s`", name, name)
	}
	return os.MkdirAll(LiveHome(stateDir, name), 0o700)
}
