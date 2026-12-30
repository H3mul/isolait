package cli

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode"

	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/sandbox"
	"github.com/H3mul/isolait/internal/session"
)

const (
	maxImage  = 20 << 20
	maxPasted = 20  // copies of a session
	maxCopied = 100 // texts that a session remembers of what it put on the clipboard
)

// images brings the images of the host whose paths the user pastes into one session.
type images struct {
	dir    string // the host side of /isolait/pasted; an older session has none
	copied string // hashes of what programs in the session put on the clipboard, for all of its terminals
}

func imagesOf(base, id string) images {
	return images{daemon.PastedDir(base, id), filepath.Join(session.Dir(base, id), "copied")}
}

// paste returns what the agent gets for a paste: the path of a copy when it is the path of an image, else the text.
func (m images) paste(text []byte) []byte {
	for _, p := range pastedPaths(string(text)) {
		if m.fromSession(p) {
			break
		}
		if name, err := m.bring(p); err == nil {
			return []byte(path.Join(sandbox.PastedDir, name))
		}
	}
	return text
}

// pastedPaths are the paths that text can stand for: as it is, in quotes, or as a shell writes it.
func pastedPaths(text string) (out []string) {
	text = strings.TrimSpace(text)
	if strings.IndexFunc(text, unicode.IsControl) >= 0 {
		return nil
	}
	if n := len(text); n > 2 && (text[0] == '\'' || text[0] == '"') && text[n-1] == text[0] {
		return absolute(text[1 : n-1])
	}
	var plain strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+1 < len(text) {
			i++
		}
		plain.WriteByte(text[i])
	}
	return absolute(text, plain.String())
}

func absolute(paths ...string) (out []string) {
	for _, p := range slices.Compact(paths) {
		if filepath.IsAbs(p) {
			out = append(out, p)
		}
	}
	return out
}

// bring copies the image src to the session and returns its name there.
func (m images) bring(src string) (name string, err error) {
	old, err := os.ReadDir(m.dir)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // without waiting for a pipe
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxImage {
		return "", errors.New("no file, or too large")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxImage+1))
	if err != nil {
		return "", err
	}
	kind := imageKind(b)
	if kind == "" || len(b) > maxImage {
		return "", errors.New("no image")
	}
	age := func(e os.DirEntry) (t int64) {
		if fi, err := e.Info(); err == nil {
			t = fi.ModTime().UnixNano()
		}
		return t
	}
	slices.SortFunc(old, func(a, b os.DirEntry) int { return cmp.Compare(age(a), age(b)) })
	for len(old) >= maxPasted {
		os.Remove(filepath.Join(m.dir, old[0].Name()))
		old = old[1:]
	}
	out, err := os.CreateTemp(m.dir, "image-*."+kind)
	if err != nil {
		return "", err
	}
	_, err = out.Write(b)
	if err = errors.Join(err, out.Close()); err != nil {
		os.Remove(out.Name())
		return "", err
	}
	return filepath.Base(out.Name()), nil
}

// imageKind tells by the first bytes what kind of image b is, or "".
func imageKind(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		return "png"
	case bytes.HasPrefix(b, []byte("\xff\xd8\xff")):
		return "jpg"
	case bytes.HasPrefix(b, []byte("GIF87a")), bytes.HasPrefix(b, []byte("GIF89a")):
		return "gif"
	case len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP":
		return "webp"
	}
	return ""
}

// mark is a hash of text without what a terminal or a shell may add or drop on the way through the clipboard.
func mark(text string) string {
	sum := sha256.Sum256([]byte(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) || strings.ContainsRune("'\"\\", r) {
			return -1
		}
		return r
	}, text)))
	return hex.EncodeToString(sum[:])
}

func (m images) marks() []string {
	b, _ := os.ReadFile(m.copied)
	return strings.Fields(string(b))
}

// note remembers a text that a program in the session puts on the clipboard.
func (m images) note(text []byte) {
	if len(text) > 2*4096 {
		return // longer than any path
	}
	all := append(m.marks(), mark(string(text)))
	os.WriteFile(m.copied, []byte(strings.Join(all[max(len(all)-maxCopied, 0):], "\n")), 0o600)
}

func (m images) fromSession(p string) bool { return slices.Contains(m.marks(), mark(p)) }
