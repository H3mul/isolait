package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const png = "\x89PNG\r\n\x1a\nrest"

func testImages(t *testing.T) (m images, dir string) {
	t.Helper()
	root := t.TempDir()
	m = images{filepath.Join(root, "pasted"), filepath.Join(root, "copied")}
	dir = filepath.Join(root, "host")
	os.Mkdir(m.dir, 0o700)
	os.Mkdir(dir, 0o700)
	return m, dir
}

// paste-images 1.3
func TestPasteBringsOnlyImages(t *testing.T) {
	m, dir := testImages(t)
	at := func(name string) string { return filepath.Join(dir, name) }
	for name, body := range map[string]string{"a.png": png, "a b.txt": "\xff\xd8\xffrest", "c": "GIF89arest", "d": "RIFF0000WEBPrest", "key.png": "-----BEGIN KEY", "wav": "RIFF0000WAVErest",
		"big": png + strings.Repeat("x", maxImage), "max": png + strings.Repeat("x", maxImage-len(png)), "empty": ""} {
		if err := os.WriteFile(at(name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	os.Symlink(at("a.png"), at("link.png"))
	if err := syscall.Mkfifo(at("pipe.png"), 0o600); err != nil {
		t.Fatal(err)
	}
	spaced := strings.ReplaceAll(at("a b.txt"), " ", `\ `)
	for text, ending := range map[string]string{at("a.png"): "png", at("a b.txt"): "jpg", "'" + at("a b.txt") + "'": "jpg", `"` + at("c") + `"`: "gif", spaced: "jpg", at("d") + " \n": "webp", at("max"): "png"} {
		got := string(m.paste([]byte(text)))
		name, ok := strings.CutPrefix(got, "/isolait/pasted/")
		if !ok || !strings.HasSuffix(name, "."+ending) {
			t.Errorf("%q: %q", text, got)
			continue
		}
		src := strings.Trim(strings.TrimSpace(strings.ReplaceAll(text, `\`, "")), `'"`)
		want, _ := os.ReadFile(src)
		if b, err := os.ReadFile(filepath.Join(m.dir, name)); err != nil || !bytes.Equal(b, want) {
			t.Errorf("%q: another content, %v", text, err)
		}
	}
	for _, text := range []string{at("key.png"), at("wav"), at("big"), at("empty"), at("link.png"), at("pipe.png"), dir, at("none.png"), "see " + at("a.png"), at("a.png") + "\n" + at("c"), "a.png", "'" + at("a.png"), "/", "'", ""} {
		before, _ := os.ReadDir(m.dir)
		if got := string(m.paste([]byte(text))); got != text {
			t.Errorf("%q became %q", text, got)
		}
		if after, _ := os.ReadDir(m.dir); len(after) != len(before) {
			t.Errorf("%q left a file", text)
		}
	}
	if got := string((images{dir: at("no-such")}).paste([]byte(at("a.png")))); got != at("a.png") {
		t.Errorf("a session without the folder: %q", got)
	}
}

func TestPasteKeepsTheLastCopies(t *testing.T) {
	m, dir := testImages(t)
	src := filepath.Join(dir, "a")
	os.WriteFile(src, []byte(png), 0o600)
	first := filepath.Base(string(m.paste([]byte(src))))
	os.Chtimes(filepath.Join(m.dir, first), time.Time{}, time.Now().Add(-time.Hour))
	last := ""
	for range maxPasted {
		last = filepath.Base(string(m.paste([]byte(src))))
	}
	left, _ := os.ReadDir(m.dir)
	if _, err := os.Stat(filepath.Join(m.dir, first)); err == nil || len(left) != maxPasted {
		t.Errorf("%d copies, the oldest among them: %v", len(left), err == nil)
	}
	if _, err := os.Stat(filepath.Join(m.dir, last)); err != nil {
		t.Error(err)
	}
}

// paste-images 1.4: the session cannot put the path of a file of the host on the clipboard and get the file.
func TestPasteOfWhatTheSessionCopied(t *testing.T) {
	m, dir := testImages(t)
	src := filepath.Join(dir, "a b.png")
	os.WriteFile(src, []byte(png), 0o600)
	for _, form := range []string{src, "'" + src + "'", strings.ReplaceAll(src, " ", `\ `), src + "\n", "\t" + src, strings.ReplaceAll(src, " ", "\u00a0 ")} {
		os.Remove(m.copied)
		m.note([]byte(form))
		for _, text := range []string{form, src} {
			if got := string(m.paste([]byte(text))); got != text {
				t.Errorf("copied %q, pasted %q: %q", form, text, got)
			}
		}
	}
	for range maxCopied {
		m.note([]byte("x"))
	}
	if got := string(m.paste([]byte(src))); got == src {
		t.Error("remembered for ever")
	}
}
