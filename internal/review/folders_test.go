package review

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/H3mul/isolait/internal/held"
)

func TestFoldersToHold(t *testing.T) {
	p := repo(t)
	p.write(".gitignore", "node_modules/\n/dist/\nlib\n*.o\n.claude/\n../out/\na/b/\nx*/\n!keep/\nlink/\n:odd/\n")
	p.write("src/b.o", "o")
	p.write("pkg/node_modules/x.js", "x")
	p.write(".claude/settings.json", "{}")
	p.write(":odd/f", "f")
	os.Symlink("/etc", filepath.Join(p.dir, "link"))
	folders := func() (string, string) {
		t.Helper()
		f, notes, err := p.storeAt(p.dir).Folders()
		if err != nil {
			t.Fatal(err)
		}
		return " " + strings.Join(f, " ") + " ", strings.Join(notes, "\n")
	}
	got, _ := folders()
	for _, w := range []string{"dist", "node_modules", "pkg/node_modules", ":odd"} {
		if !strings.Contains(got, " "+w+" ") {
			t.Errorf("%s is not held: %s", w, got)
		}
	}
	for _, w := range []string{"src", "link", "keep", "pkg", "lib"} {
		if strings.Contains(got, " "+w+" ") {
			t.Errorf("%s is held: %s", w, got)
		}
	}
	for _, d := range []string{"lib", "keep", "../out"} {
		if _, err := os.Lstat(filepath.Join(p.dir, d)); err == nil {
			t.Errorf("%s was made", d)
		}
	}
	if s := p.git("status", "--porcelain", "dist", "node_modules"); s != "" {
		t.Errorf("git shows the empty folders: %s", s)
	}
	p.begin()

	// what the review says of a held folder, one that is no longer ignored, and one that reached the host
	s := p.storeAt(p.dir)
	set, err := held.Open(s.HeldDir(), "s1")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"dist", "node_modules"} {
		l, err := set.Layer(d)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(l, "up", "f"), nil, 0o644)
	}
	set.Close()
	p.write("node_modules/x", "x")
	r := p.review()
	has(t, r, "dist/: held in the sandbox, what was", "node_modules/: held", "pkg/node_modules/: ignored and not held")
	hasNot(t, r, "node_modules/: ignored, not compared")
	p.write(".gitignore", "node_modules/\n")
	has(t, p.review(), "dist/: held in the sandbox, but git NO LONGER ignores it")
	if _, notes := folders(); !strings.Contains(notes, "wrote into dist is kept but not shown") {
		t.Errorf("a kept layer that is not used is not named: %s", notes)
	}

	for i := 0; i < held.Max+3; i++ {
		p.write("m"+strconv.Itoa(i)+"/node_modules/x", "x")
	}
	got, notes := folders()
	if n := len(strings.Fields(got)); n != held.Max || !strings.Contains(notes, "only the first 64") {
		t.Errorf("%d held; %s", n, notes)
	}
}

// pytest, uv and python -m venv put a .gitignore with "*" into their folder: git then lists the folder and those in it.
func TestFolderWithItsOwnIgnoreFileIsHeldOnce(t *testing.T) {
	p := repo(t)
	p.write(".venv/.gitignore", "*\n")
	p.write(".venv/lib/python/x.py", "x")
	p.write("src/.pytest_cache/.gitignore", "*\n")
	p.write("src/.pytest_cache/v/cache/lastfailed", "x")
	f, notes, err := p.storeAt(p.dir).Folders()
	if err != nil || strings.Join(f, " ") != ".venv node_modules src/.pytest_cache" || len(notes) != 0 {
		t.Errorf("%q, %q, %v", f, notes, err)
	}
}
