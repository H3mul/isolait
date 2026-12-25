package profile

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// within fails the test when f does not return at once: a host command that opens a FIFO blocks for ever.
func within(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the command hangs on what the agent put in the live home")
	}
}

// 7.3: what the agent leaves at a managed path cannot hang a host command or make it read without limit. The row says
// so, the path is kept, and --prefer declared replaces a file but never a directory.
func TestLivePathsThatAreNotComparable(t *testing.T) {
	const copied, merged = ".bashrc", ".claude/settings.json"
	plant := map[string]func(string) error{
		"fifo":      func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"directory": func(p string) error { return os.MkdirAll(filepath.Join(p, "x"), 0o755) },
		"oversized": func(p string) error { return os.WriteFile(p, make([]byte, maxFile+1), 0o600) },
		"no access": func(p string) error { return os.WriteFile(p, []byte("x"), 0) },
	}
	for kind, put1 := range plant {
		for _, rel := range []string{copied, merged} {
			t.Run(kind+" "+rel, func(t *testing.T) {
				if kind == "no access" && os.Getuid() == 0 {
					t.Skip("root reads everything")
				}
				decl, srcs, home, manifest := layout(t)
				put(t, filepath.Join(decl, "home", copied), "one\n", 0o644)
				put(t, filepath.Join(decl, "home", merged), `{"model":"opus"}`, 0o644)
				srcs[0].Merges = []Merge{{Path: merged, Keys: []string{"model"}}}
				sync := func(o Options) (rows []Row) {
					t.Helper()
					within(t, func() {
						var err error
						if rows, _, err = Sync(srcs, Policy{}, home, manifest, o); err != nil {
							t.Error(err)
						}
					})
					return rows
				}
				sync(Options{Apply: true})
				live := filepath.Join(home, rel)
				os.Remove(live)
				if err := put1(live); err != nil {
					t.Fatal(err)
				}
				for _, o := range []Options{{}, {Apply: true}} {
					if r := rowOf(t, sync(o), rel); r.State != "not comparable" || r.Action != ActKeep {
						t.Errorf("apply %v: %+v", o.Apply, r)
					}
				}
				sync(Options{Apply: true, Prefer: "declared"})
				fi, err := os.Lstat(live)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "directory" {
					if !fi.IsDir() {
						t.Error("--prefer declared replaced a directory")
					}
				} else if !fi.Mode().IsRegular() || fi.Size() > 100 || !strings.Contains(read(t, live), map[string]string{copied: "one", merged: "opus"}[rel]) {
					t.Errorf("--prefer declared did not replace the file: %v", fi)
				}
			})
		}
	}
}

// 7.10: the dry run of a first push shows what the push does: a file that exists is kept, not created.
func TestFirstPushShowsWhatItKeeps(t *testing.T) {
	decl, srcs, home, manifest := layout(t)
	put(t, filepath.Join(decl, "home", "same"), "one\n", 0o644)
	put(t, filepath.Join(decl, "home", "differs"), "one\n", 0o644)
	put(t, filepath.Join(decl, "home", "absent"), "one\n", 0o644)
	put(t, filepath.Join(decl, "home", "m.json"), `{"a":1,"b":2,"c":3}`, 0o644)
	srcs[0].Merges = []Merge{{Path: "m.json", Keys: []string{"a", "b", "c"}}}
	put(t, filepath.Join(home, "same"), "one\n", 0o644)
	put(t, filepath.Join(home, "differs"), "mine\n", 0o644)
	put(t, filepath.Join(home, "m.json"), `{"a":1,"b":9}`, 0o644)
	want := map[string]string{"same": ActNone, "differs": ActKeep, "absent": ActCreate, "m.json#a": ActNone, "m.json#b": ActUpdate, "m.json#c": ActCreate}
	for _, apply := range []bool{false, true} {
		rows, _, err := Sync(srcs, Policy{}, home, manifest, Options{Apply: apply})
		if err != nil {
			t.Fatal(err)
		}
		for p, a := range want {
			if r := rowOf(t, rows, p); r.Action != a {
				t.Errorf("apply %v: %+v, want action %s", apply, r, a)
			}
		}
	}
	if read(t, filepath.Join(home, "differs")) != "mine\n" || keysOf(t, filepath.Join(home, "m.json"))["b"] != "2" {
		t.Error("the push did something else than it showed")
	}
}

// 7.10: a path named in reset --keep keeps its content and is recorded, so the next push reports it as live-only.
func TestResetKeepIsNotAConflict(t *testing.T) {
	decl, srcs, home, manifest := layout(t)
	put(t, filepath.Join(decl, "home", ".cfg", "a"), "declared\n", 0o644)
	put(t, filepath.Join(decl, "home", "m.json"), `{"a":1}`, 0o644)
	srcs[0].Merges = []Merge{{Path: "m.json", Keys: []string{"a"}}}
	put(t, filepath.Join(home, ".cfg", "a"), "mine\n", 0o644)
	put(t, filepath.Join(home, "m.json"), `{"a":9}`, 0o644)
	if _, err := Reset(home, manifest, []string{".cfg", "m.json"}, nil, srcs, Policy{}); err != nil {
		t.Fatal(err)
	}
	rows := dry(t, srcs, home, manifest)
	for _, p := range []string{".cfg/a", "m.json#a"} {
		if r := rowOf(t, rows, p); r.State != StateLiveOnly {
			t.Errorf("%+v, want live-only", r)
		}
	}
	if keysOf(t, filepath.Join(home, "m.json"))["a"] != "9" {
		t.Error("the kept file was changed")
	}
}

// 7.4: an edit of a file inside a linked directory is noticed, for a symlink in home/ and for a [[link]].
func TestFingerprintSeesInsideLinkedDirectories(t *testing.T) {
	for _, viaSymlink := range []bool{true, false} {
		decl, srcs, home, manifest := layout(t)
		dir := filepath.Join(t.TempDir(), "plugins")
		file := filepath.Join(dir, "sub", "a.json")
		put(t, file, "{}", 0o644)
		os.MkdirAll(filepath.Join(decl, "home"), 0o755)
		if viaSymlink {
			os.Symlink(dir, filepath.Join(decl, "home", "plugins"))
		} else {
			srcs[0].Links = []Link{{Src: dir, Dst: "plugins"}}
		}
		if _, _, err := Sync(srcs, Policy{}, home, manifest, Options{Apply: true}); err != nil {
			t.Fatal(err)
		}
		if stale, _ := OutOfDate(manifest, srcs); stale {
			t.Fatal("out of date right after a push")
		}
		later := time.Now().Add(time.Hour)
		os.Chtimes(file, later, later)
		if stale, _ := OutOfDate(manifest, srcs); !stale {
			t.Errorf("symlink %v: an edit inside the linked directory is not noticed", viaSymlink)
		}
	}
}
