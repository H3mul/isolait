package profile

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// linkEnv is a host layout: a home, isolait's directories and a declared profile with an empty home/.
type linkEnv struct {
	root, host, protect string
	decl                Source
}

func newLinkEnv(t *testing.T) linkEnv {
	t.Helper()
	root := t.TempDir()
	e := linkEnv{root: root, host: filepath.Join(root, "fakehome"), protect: filepath.Join(root, "cfg", "isolait")}
	e.decl = Source{Dir: filepath.Join(root, "cfg", "profiles", "work")}
	for _, d := range []string{e.host, e.protect, filepath.Join(e.decl.Dir, "home")} {
		os.MkdirAll(d, 0o755)
	}
	return e
}

func (e linkEnv) policy() Policy { return Policy{HostHome: e.host, Protect: []string{e.protect}} }

func (e linkEnv) declare(t *testing.T, dst, src string) {
	t.Helper()
	p := filepath.Join(e.decl.Dir, "home", dst)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.Symlink(src, p); err != nil {
		t.Fatal(err)
	}
}

// 3.1: each refusal names the link (or the rule), and the allow key is the only way past the credential rules.
func TestLinkRefusalsNameTheLink(t *testing.T) {
	e := newLinkEnv(t)
	// the location rule alone must refuse these: their file names are not credential-looking
	os.MkdirAll(filepath.Join(e.host, ".gnupg"), 0o700)
	os.WriteFile(filepath.Join(e.host, ".gnupg", "pubring.kbx"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(e.host, ".gitconfig"), []byte("[user]\n"), 0o644)
	os.WriteFile(filepath.Join(e.protect, "trust.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(e.host, ".claude.json"), []byte("{}"), 0o600)
	cases := map[string]string{
		"gnupg dir":         filepath.Join(e.host, ".gnupg"),
		"gnupg file":        filepath.Join(e.host, ".gnupg", "pubring.kbx"),
		"credential name":   filepath.Join(e.host, ".claude.json"),
		"isolait dir":       filepath.Join(e.protect, "trust.json"),
		"contains the home": e.root,
	}
	for name, target := range cases {
		e.decl.Links = nil
		e.decl.Dir = filepath.Join(e.root, "cfg", "profiles", "work")
		os.RemoveAll(filepath.Join(e.decl.Dir, "home"))
		os.MkdirAll(filepath.Join(e.decl.Dir, "home"), 0o755)
		e.declare(t, ".x", target)
		_, _, err := Declared([]Source{e.decl}, e.policy())
		if err == nil || !strings.Contains(err.Error(), "link .x") {
			t.Errorf("%s: want a refusal naming the link, got %v", name, err)
		}
	}
	// the exact allow path is the only way past the credential rules
	p := e.policy()
	p.Allow = []string{filepath.Join(e.host, ".claude.json")}
	os.RemoveAll(filepath.Join(e.decl.Dir, "home"))
	os.MkdirAll(filepath.Join(e.decl.Dir, "home"), 0o755)
	e.declare(t, ".y", filepath.Join(e.host, ".claude.json"))
	if _, _, err := Declared([]Source{e.decl}, p); err != nil {
		t.Errorf("allowed exact path refused: %v", err)
	}
}

// Dangling and looping links fail the push naming the link; they are never silently skipped.
func TestDanglingAndLoopingLinksFail(t *testing.T) {
	e := newLinkEnv(t)
	e.declare(t, ".dangling", filepath.Join(e.host, "missing"))
	if _, _, err := Declared([]Source{e.decl}, e.policy()); err == nil || !strings.Contains(err.Error(), "link .dangling") {
		t.Errorf("dangling link: %v", err)
	}
	os.Remove(filepath.Join(e.decl.Dir, "home", ".dangling"))
	loop := filepath.Join(e.host, "loop")
	os.Symlink(loop, loop)
	e.declare(t, ".loop", loop)
	if _, _, err := Declared([]Source{e.decl}, e.policy()); err == nil || !strings.Contains(err.Error(), "link .loop") {
		t.Errorf("looping link: %v", err)
	}
}

// A target that is neither a regular file nor a directory is refused, naming the link.
func TestSpecialTargetIsRefused(t *testing.T) {
	e := newLinkEnv(t)
	fifo := filepath.Join(e.host, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("cannot create a fifo here")
	}
	e.declare(t, ".pipe", fifo)
	if _, _, err := Declared([]Source{e.decl}, e.policy()); err == nil || !strings.Contains(err.Error(), "link .pipe") {
		t.Errorf("special target: %v", err)
	}
}

// Directory links: nested symlinks are skipped and reported; the total cap applies to what is copied.
func TestDirectoryLinkCapsAndNestedSymlinks(t *testing.T) {
	e := newLinkEnv(t)
	dir := filepath.Join(e.host, "plugins")
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	os.WriteFile(filepath.Join(dir, "sub", "a.json"), []byte("{}"), 0o644)
	os.Symlink(filepath.Join(e.host, ".gitconfig"), filepath.Join(dir, "nested"))
	e.declare(t, ".claude/plugins", dir)
	out, warn, err := Declared([]Source{e.decl}, e.policy())
	if err != nil {
		t.Fatal(err)
	}
	if e := out[filepath.Join(".claude/plugins", "sub", "a.json")]; string(e.Data) != "{}" || e.LinkSrc != filepath.Join(dir, "sub", "a.json") {
		t.Errorf("directory link content %+v", e)
	}
	if len(warn) != 1 || !strings.Contains(warn[0], "nested") {
		t.Errorf("nested symlink not reported: %v", warn)
	}

	big := filepath.Join(e.host, "big")
	os.MkdirAll(big, 0o755)
	chunk := strings.Repeat("x", maxFile)
	for i := 0; i < 9; i++ { // 9 MiB in total: over the cap
		os.WriteFile(filepath.Join(big, string(rune('a'+i))), []byte(chunk), 0o644)
	}
	e.declare(t, ".big", big)
	if _, _, err := Declared([]Source{e.decl}, e.policy()); err == nil || !strings.Contains(err.Error(), "in total") {
		t.Errorf("total cap not enforced: %v", err)
	}
}

// chezmoi-style: a declared tree made only of relative and absolute symlinks resolves to real files.
func TestChezmoiStyleTreeResolves(t *testing.T) {
	e := newLinkEnv(t)
	dots := filepath.Join(e.host, "dotfiles")
	os.MkdirAll(dots, 0o755)
	os.WriteFile(filepath.Join(dots, "bashrc"), []byte("alias x=y\n"), 0o644)
	os.WriteFile(filepath.Join(dots, "gitconfig"), []byte("[user]\n"), 0o644)
	e.declare(t, ".bashrc", filepath.Join(dots, "bashrc")) // absolute
	rel, _ := filepath.Rel(filepath.Join(e.decl.Dir, "home"), filepath.Join(dots, "gitconfig"))
	e.declare(t, ".gitconfig", rel) // relative to the link
	out, _, err := Declared([]Source{e.decl}, e.policy())
	if err != nil {
		t.Fatal(err)
	}
	if string(out[".bashrc"].Data) != "alias x=y\n" || string(out[".gitconfig"].Data) != "[user]\n" {
		t.Errorf("resolved content %+v", out)
	}
	if out[".gitconfig"].LinkSrc != filepath.Join(dots, "gitconfig") {
		t.Errorf("link source %q", out[".gitconfig"].LinkSrc)
	}
}

// 7.1, 7.2: every file of a linked directory is checked by its location, not only the directory. One such file can be
// allowed by its own path; a folder in allow_sensitive_link is an error, so a new secret in it is never copied unseen.
func TestCredentialInsideALinkedDirectory(t *testing.T) {
	e := newLinkEnv(t)
	docker := filepath.Join(e.host, ".docker")
	secret := filepath.Join(docker, "config.json")
	put(t, secret, `{"auths":{}}`, 0o600)
	put(t, filepath.Join(docker, "daemon.json"), "{}", 0o644)
	e.declare(t, ".docker", docker)
	declared := func(allow ...string) (map[string]Entry, error) {
		p := e.policy()
		p.Allow = allow
		out, _, err := Declared([]Source{e.decl}, p)
		return out, err
	}
	if _, err := declared(); err == nil || !strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "allow_sensitive_link") {
		t.Errorf("want a refusal naming %s, got %v", secret, err)
	}
	if out, err := declared(secret); err != nil || string(out[".docker/config.json"].Data) != `{"auths":{}}` {
		t.Errorf("a file allowed by its own path: %v %v", out, err)
	}
	if _, err := declared(docker); err == nil || !strings.Contains(err.Error(), docker) || !strings.Contains(err.Error(), "folder") {
		t.Errorf("want an error naming the folder in allow_sensitive_link, got %v", err)
	}
}

// 7.5: ~/.config/gh and files named credentials are refused, as a link and inside a linked directory.
func TestGhAndCredentialsFilesAreRefused(t *testing.T) {
	for _, target := range []string{".config/gh", ".config/gh/hosts.yml", "tool/credentials", "tool"} {
		e := newLinkEnv(t)
		put(t, filepath.Join(e.host, ".config/gh/hosts.yml"), "oauth_token: x\n", 0o600)
		put(t, filepath.Join(e.host, "tool/credentials"), "x\n", 0o600)
		e.declare(t, ".x", filepath.Join(e.host, target))
		if _, _, err := Declared([]Source{e.decl}, e.policy()); err == nil || !strings.Contains(err.Error(), "link .x") {
			t.Errorf("%s: want a refusal, got %v", target, err)
		}
	}
}
