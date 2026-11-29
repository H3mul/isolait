package profile

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Policy decides which host paths a link may copy from. Paths are resolved (symlinks followed) before the check.
// The rules mirror the mount deny list by path: isolait's own directories and the host home (as a directory
// target) are never copied from; credential locations and credential-looking names are refused unless the exact
// path is in Allow (the global allow_sensitive_link key).
type Policy struct {
	HostHome string   // the user's home directory
	Protect  []string // isolait's config, state and runtime directories
	Allow    []string // exact resolved paths the user allowed despite the credential rules
}

// credentialDirs are relative to the host home; anything under them is refused too.
var credentialDirs = []string{".ssh", ".aws", ".gnupg", ".config/gcloud", ".kube", ".docker/config.json", ".netrc", ".git-credentials"}

// credentialNames are file names (any directory) that look like credentials.
var credentialNames = []string{".credentials.json", ".claude.json", "auth.json", ".netrc", ".git-credentials", "id_*", "*.pem", "*.key"}

// LooksLikeCredential reports whether a file name is one of the credential-looking names.
func LooksLikeCredential(name string) bool {
	for _, pat := range credentialNames {
		if ok, _ := filepath.Match(pat, name); ok {
			return true
		}
	}
	return false
}

// Check vets a resolved host path before anything is copied from it.
func (p Policy) Check(real string) error {
	for _, a := range p.Allow {
		if filepath.Clean(a) == real {
			return nil
		}
	}
	for _, d := range p.Protect {
		if related(real, d) {
			return fmt.Errorf("%s is inside or contains isolait's own directory %s", real, d)
		}
	}
	if p.HostHome != "" {
		if real == p.HostHome || strings.HasPrefix(p.HostHome, real+"/") {
			return fmt.Errorf("%s contains the host home directory", real)
		}
		for _, d := range credentialDirs {
			loc := filepath.Join(p.HostHome, d)
			if real == loc || strings.HasPrefix(real, loc+"/") {
				return fmt.Errorf("%s is a credential location (~/%s); to link it anyway, list this exact path in allow_sensitive_link in the global config", real, d)
			}
		}
	}
	if LooksLikeCredential(filepath.Base(real)) {
		return fmt.Errorf("%s has a credential-looking name; to link it anyway, list this exact path in allow_sensitive_link in the global config", real)
	}
	return nil
}

func related(a, b string) bool {
	in := func(p, dir string) bool { return p == dir || strings.HasPrefix(p, strings.TrimRight(dir, "/")+"/") }
	return in(a, b) || in(b, a)
}

// reader resolves links and reads declared files under the size caps; one reader serves one Declared call.
type reader struct {
	pol   Policy
	total int64
	warn  []string
}

// resolve turns the link at dst (in the home) into entries: a file is one entry, a directory its files (nested
// symlinks are skipped and reported). The target is resolved, vetted and read; a dangling link, a loop or a
// target that is neither a file nor a directory fails naming the link.
func (r *reader) resolve(dst, src string, out map[string]Entry) error {
	real, err := filepath.EvalSymlinks(src)
	if err != nil {
		return fmt.Errorf("link %s -> %s: %w", dst, src, err)
	}
	if err := r.pol.Check(real); err != nil {
		return fmt.Errorf("link %s: %w", dst, err)
	}
	fi, err := os.Stat(real)
	if err != nil {
		return fmt.Errorf("link %s: %w", dst, err)
	}
	switch {
	case fi.Mode().IsRegular():
		e, err := r.read(real, fi)
		if err != nil {
			return fmt.Errorf("link %s: %w", dst, err)
		}
		e.LinkSrc = real
		out[dst] = e
		return nil
	case fi.IsDir():
		return filepath.WalkDir(real, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return fmt.Errorf("link %s: %w", dst, err)
			}
			rel, _ := filepath.Rel(real, p)
			if d.IsDir() {
				return nil
			}
			if !d.Type().IsRegular() {
				r.warn = append(r.warn, fmt.Sprintf("link %s: skipped %s (only regular files are copied from a linked directory)", dst, filepath.Join(real, rel)))
				return nil
			}
			if LooksLikeCredential(d.Name()) {
				return fmt.Errorf("link %s: %s has a credential-looking name; to link it anyway, list the link's exact path in allow_sensitive_link", dst, filepath.Join(real, rel))
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			e, err := r.read(p, fi)
			if err != nil {
				return fmt.Errorf("link %s: %w", dst, err)
			}
			e.LinkSrc = filepath.Join(real, rel)
			out[filepath.Join(dst, rel)] = e
			return nil
		})
	}
	return fmt.Errorf("link %s: %s is neither a regular file nor a directory", dst, real)
}

// read loads one regular file under the caps.
func (r *reader) read(path string, fi fs.FileInfo) (Entry, error) {
	if fi.Size() > maxFile {
		return Entry{}, fmt.Errorf("%s is larger than %d bytes", path, maxFile)
	}
	if r.total += fi.Size(); r.total > maxTotal {
		return Entry{}, fmt.Errorf("the declared files are larger than %d bytes in total", maxTotal)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Entry{}, err
	}
	return Entry{Data: b, Mode: fi.Mode().Perm() &^ 0o002}, nil
}
