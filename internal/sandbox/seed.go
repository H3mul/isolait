package sandbox

import (
	"io/fs"
	"os"
	"path/filepath"
)

// SkelDir is the skeleton the agent home is seeded from.
const SkelDir = "/etc/skel"

// embeddedSkel is used when the skeleton directory has no regular files: a minimal Ubuntu-like bash setup.
var embeddedSkel = map[string]string{
	".profile": `# ~/.profile: executed by bash for login shells.
if [ -n "$BASH_VERSION" ] && [ -f "$HOME/.bashrc" ]; then
    . "$HOME/.bashrc"
fi
`,
	".bashrc": `# ~/.bashrc: executed by bash for interactive non-login shells.
case $- in
    *i*) ;;
      *) return;;
esac

HISTCONTROL=ignoreboth
shopt -s histappend
HISTSIZE=1000
HISTFILESIZE=2000
shopt -s checkwinsize

alias ls='ls --color=auto'
alias grep='grep --color=auto'
PS1='\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '
`,
	".bash_logout": "# ~/.bash_logout: executed by bash when a login shell exits.\n",
}

// A skeleton is a few dotfiles. Some systems (CI images) put whole toolchains in /etc/skel, so files over
// maxSeedFile are skipped and copying stops after maxSeedTotal bytes: starting a session must not read hundreds of MB.
const (
	maxSeedFile  = 1 << 20
	maxSeedTotal = 8 << 20
)

// SkelFiles returns the skeleton's regular files (path relative to skel -> content), or the embedded set when skel
// has none. Files over maxSeedFile are skipped and reading stops after maxSeedTotal bytes.
func SkelFiles(skel string) (map[string][]byte, error) {
	files := map[string][]byte{}
	found := false
	total := int64(0)
	err := filepath.WalkDir(skel, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == skel {
				return nil // no skeleton directory
			}
			return err
		}
		rel, _ := filepath.Rel(skel, p)
		switch {
		case d.IsDir():
			return nil
		case d.Type().IsRegular():
			found = true
			if fi, err := d.Info(); err != nil || fi.Size() > maxSeedFile {
				return nil
			} else if total += fi.Size(); total > maxSeedTotal {
				return filepath.SkipAll
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			files[rel] = b
		}
		return nil // symlinks and special files are not copied
	})
	if err != nil {
		return nil, err
	}
	if found {
		return files, nil
	}
	for name, body := range embeddedSkel {
		files[name] = []byte(body)
	}
	return files, nil
}

// SeedHome creates the files of skel (the embedded set when skel has none) that are missing from home.
// Existing files are never touched and nothing is read from the user's real home.
func SeedHome(home, skel string) error {
	files, err := SkelFiles(skel)
	if err != nil {
		return err
	}
	for rel, b := range files {
		dst := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := writeIfMissing(dst, b); err != nil {
			return err
		}
	}
	return nil
}

func writeIfMissing(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if os.IsExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
