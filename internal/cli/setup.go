package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/pty"
	"github.com/H3mul/isolait/internal/sandbox"
	"github.com/H3mul/isolait/internal/trust"
	"github.com/spf13/cobra"
)

// What `profile setup` takes of an agent's own folder. For Claude Code the list says what is copied, because the folder
// also holds transcripts and logs of every project; OpenCode keeps those elsewhere, so its list says what is not.
var (
	claudeParts   = []string{"settings.json", "CLAUDE.md", "skills", "commands", "agents", "plugins"}
	opencodeLeave = []string{"service.json"} // the password of the user's own opencode server
	// secretText and secretNames find files that seem to hold a secret: they stay out of the declared part, which users
	// keep in git. Wrong guesses cost little: the file is then in the live home only.
	secretText  = regexp.MustCompile(`(?i)(token|secret|password|passwd|api_?key|authorization|bearer)["']?\s*[:=]|bearer\s+\S{8}`)
	secretNames = regexp.MustCompile(`(?i)^\.env|^\.(npmrc|pypirc|pgpass)$|token|secret|password|credential`)
	// loginNames are not copied at all, not even within a plugin. Unlike profile.LooksLikeCredential this leaves out
	// names such as *.pem, which packages use for public certificates.
	loginNames = regexp.MustCompile(`^(\.credentials\.json|\.claude\.json|auth\.json|credentials|\.netrc|\.git-credentials|id_(rsa|dsa|ecdsa|ed25519)(_sk)?)$`)
)

// The declared part is for small files (profile.Declared refuses more); anything beyond goes to the live home only.
const (
	setupFile  = 1 << 20
	setupTotal = 6 << 20
)

// setupItem is one file, or one symlink that is kept, on its way into the new profile.
type setupItem struct {
	src, dst string // a host path; a path in the home
	link     string // keep this symlink instead of copying src
	data     []byte // written instead of the content of src
	mode     fs.FileMode
	size     int64
	live     bool // only in the live home
}

// setupPlan is everything the wizard will write. It is made from reading only.
type setupPlan struct {
	pol     profile.Policy
	claude  string // ~/.claude, resolved: links into its state are not followed
	items   []setupItem
	total   int64    // bytes on their way to the declared part
	skipped []string // files left out, with the reason
}

// add plans the copy of host path src to dst. Symlinks are followed, except in the live home when they point into the
// tree root that is being copied. seen holds the folders above, against loops.
func (p *setupPlan) add(src, dst, root string, live bool, seen []string) {
	skip := func(why string) { p.skipped = append(p.skipped, fmt.Sprintf("%s (%s)", src, why)) }
	fi, err := os.Lstat(src)
	if err != nil {
		skip("cannot be read")
		return
	}
	real := src
	if fi.Mode()&fs.ModeSymlink != 0 {
		if real, err = filepath.EvalSymlinks(src); err != nil {
			skip("dangling link")
			return
		}
		if text, err := os.Readlink(src); err == nil && live && strings.HasPrefix(real, root+"/") {
			p.items = append(p.items, setupItem{src: src, dst: dst, link: text, live: true})
			return
		}
		if p.pol.Check(real) != nil {
			skip("links to a credential or a protected folder")
			return
		}
		if rel, err := filepath.Rel(p.claude, real); err == nil && filepath.IsLocal(rel) && !slices.Contains(claudeParts, strings.Split(rel, "/")[0]) {
			skip("links to history, logs or caches in ~/.claude")
			return
		}
		root = real
		if fi, err = os.Stat(real); err != nil {
			skip("cannot be read")
			return
		}
	}
	switch {
	case fi.IsDir():
		if slices.Contains(seen, real) {
			skip("link to a folder above it")
			return
		}
		ents, err := os.ReadDir(real)
		if err != nil {
			skip("cannot be read")
			return
		}
		live = live || filepath.Base(dst) == "node_modules"
		for _, e := range ents {
			p.add(filepath.Join(real, e.Name()), filepath.Join(dst, e.Name()), root, live, append(slices.Clone(seen), real))
		}
	case fi.Mode().IsRegular():
		if loginNames.MatchString(filepath.Base(real)) || !live && profile.LooksLikeCredential(filepath.Base(real)) {
			skip("looks like a credential")
			return
		}
		if syscall.Access(real, 4) != nil {
			skip("cannot be read")
			return
		}
		if !live && fi.Size() <= setupFile {
			b, err := os.ReadFile(real)
			live = err != nil || secretNames.MatchString(filepath.Base(real)) || filepath.Ext(real) != ".md" && secretText.Match(b) // instructions talk about keys
		}
		if live = live || fi.Size() > setupFile || p.total+fi.Size() > setupTotal; !live {
			p.total += fi.Size()
		}
		p.items = append(p.items, setupItem{src: real, dst: dst, mode: fi.Mode().Perm() &^ 0o022, size: fi.Size(), live: live})
	default:
		skip("not a regular file")
	}
}

// find returns the planned item for dst, or nil.
func (p *setupPlan) find(dst string) *setupItem {
	for i := range p.items {
		if p.items[i].dst == dst {
			return &p.items[i]
		}
	}
	return nil
}

// setKeys changes keys of the JSON object that is planned for dst, keeping its other keys; a file that is not planned
// yet is created. A key like "sandbox.enabled" reaches into an object.
func (p *setupPlan) setKeys(dst string, keys map[string]any) error {
	it := p.find(dst)
	if it == nil {
		p.items = append(p.items, setupItem{dst: dst, mode: 0o644, data: []byte("{}")})
		it = &p.items[len(p.items)-1]
	}
	b := it.data
	if b == nil {
		var err error
		if b, err = os.ReadFile(it.src); err != nil {
			return err
		}
	}
	top := map[string]json.RawMessage{}
	if err := json.Unmarshal(b, &top); err != nil {
		return fmt.Errorf("%s cannot be changed, so nothing was written: %w", it.src, err)
	}
	for k, v := range keys {
		val, err := json.Marshal(v)
		if err != nil {
			return err
		}
		outer, inner, nested := strings.Cut(k, ".")
		if nested {
			obj := map[string]json.RawMessage{}
			if json.Unmarshal(top[outer], &obj) != nil || obj == nil {
				obj = map[string]json.RawMessage{}
			}
			obj[inner] = val
			if val, err = json.Marshal(obj); err != nil {
				return err
			}
		}
		top[outer] = val
	}
	out, err := json.MarshalIndent(top, "", "  ")
	if err != nil {
		return err
	}
	it.data, it.size = append(out, '\n'), int64(len(out))
	return nil
}

// write puts the item below home.
func (it setupItem) write(home string) error {
	dst := filepath.Join(home, it.dst)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if it.link != "" {
		return os.Symlink(it.link, dst)
	}
	if it.data != nil {
		return profile.WriteAtomic(dst, it.data, it.mode)
	}
	in, err := os.Open(it.src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, it.mode|0o200)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// askLine is a yes-or-no question with a default for a bare Enter. The end of the input stops the wizard.
func askLine(in io.Reader, w io.Writer, question string, def bool) (bool, error) {
	hint := "[y/N]"
	if def {
		hint = "[Y/n]"
	}
	for {
		fmt.Fprintf(w, "%s %s ", question, hint)
		var line []byte
		for b := make([]byte, 1); ; { // byte by byte: the next question reads the rest
			if n, err := in.Read(b); n == 0 || err != nil {
				fmt.Fprintln(w)
				return false, errors.New("stopped; nothing was written")
			}
			if b[0] == '\n' {
				break
			}
			line = append(line, b[0])
		}
		switch strings.ToLower(strings.TrimSpace(string(line))) {
		case "":
			return def, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
	}
}

// setProfileKey returns the global config with `profile = name`, everything else kept as it is.
func setProfileKey(b []byte, name string) []byte {
	line := fmt.Sprintf("profile = %q", name)
	lines := strings.Split(string(b), "\n")
	done := false
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "[") {
			break // the first table: no top-level key follows
		}
		if k, _, ok := strings.Cut(l, "="); ok && strings.TrimSpace(k) == "profile" {
			lines[i], done = line, true
			break
		}
	}
	if !done {
		lines = append([]string{line}, lines...)
	}
	return []byte(strings.Join(lines, "\n"))
}

func profileSetupCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "setup [NAME]", Short: "Make a profile from your own home by answering a few questions (default: the profile default)", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := profile.Default
			if len(args) > 0 {
				name = args[0]
			}
			return setupProfile(cmd, d, name)
		},
	}
}

func setupProfile(cmd *cobra.Command, d deps, name string) (err error) {
	in, ok := cmd.InOrStdin().(*os.File)
	if !ok || !pty.IsTerminal(int(in.Fd())) {
		return errors.New("profile setup asks questions and needs a terminal; `isolait profile create NAME` makes an empty profile")
	}
	if err := profile.ValidName(name); err != nil {
		return err
	}
	p, err := d.paths()
	if err != nil {
		return err
	}
	declared, live := profile.DeclaredDir(p.GlobalDir, name), profile.LiveDir(p.StateDir, name)
	for _, dir := range []string{declared, live} {
		if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("profile %q already exists (%s); choose another name: `isolait profile setup NAME`", name, dir)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	base, err := d.runtime()
	if err != nil {
		return err
	}
	wd, _ := os.Getwd()
	res, err := config.Load(p, wd, config.Layer{}, trust.Open(p.StateDir))
	if err != nil {
		return err
	}
	w := cmd.OutOrStdout()
	yes := func(q string, def bool) bool {
		if err != nil {
			return false
		}
		var a bool
		a, err = askLine(in, w, q, def)
		return a
	}
	plan := &setupPlan{pol: profile.Policy{HostHome: home, Protect: []string{p.GlobalDir, p.StateDir, base}, Allow: res.Config.AllowSensitiveLink}}
	plan.claude = filepath.Join(home, ".claude")
	if real, err := filepath.EvalSymlinks(plan.claude); err == nil {
		plan.claude = real
	}
	isDir := func(rel string) bool { fi, err := os.Stat(filepath.Join(home, rel)); return err == nil && fi.IsDir() }
	var notes []string
	say := func(format string, a ...any) { notes = append(notes, "  "+fmt.Sprintf(format, a...)) }

	fmt.Fprintf(w, "New profile %s, made from %s. Nothing is written before you agree to the plan at the end.\n\n", name, home)

	claude, opencode := isDir(".claude"), isDir(".config/opencode")
	if claude && yes("Claude Code: copy your whole setup (settings, hooks, skills, plugins, MCP servers)? No = start empty.", true) {
		ents, err := os.ReadDir(filepath.Join(home, ".claude"))
		if err != nil {
			return err
		}
		var left []string
		for _, e := range ents {
			if !slices.Contains(claudeParts, e.Name()) {
				left = append(left, printable(e.Name()))
				continue
			}
			src := filepath.Join(home, ".claude", e.Name())
			root, _ := filepath.EvalSymlinks(src)
			plan.add(src, filepath.Join(".claude", e.Name()), root, e.Name() == "plugins", nil)
		}
		servers, hooks := map[string]json.RawMessage{}, map[string]json.RawMessage{}
		readKey(filepath.Join(home, ".claude.json"), "mcpServers", &servers)
		readKey(filepath.Join(home, ".claude", "settings.json"), "hooks", &hooks)
		if len(servers) > 0 {
			plan.items = append(plan.items, setupItem{dst: ".claude.json", mode: 0o600, data: []byte("{}"), live: true})
			if err := plan.setKeys(".claude.json", map[string]any{"mcpServers": servers}); err != nil {
				return err
			}
		}
		say("Claude Code: your setup, with hooks for %d events and %d MCP servers", len(hooks), len(servers))
		projects := map[string]struct{ McpServers map[string]json.RawMessage }{}
		readKey(filepath.Join(home, ".claude.json"), "projects", &projects)
		single := 0
		for _, p := range projects {
			single += len(p.McpServers)
		}
		if single > 0 {
			say("  not copied: %d MCP servers that you set up for single projects", single)
		}
		if len(left) > 0 {
			say("  not copied from ~/.claude: %s", strings.Join(left, ", "))
		}
	}
	if opencode && yes("OpenCode: copy your whole setup (~/.config/opencode)? No = start empty.", true) {
		dir := filepath.Join(home, ".config", "opencode")
		ents, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		root, _ := filepath.EvalSymlinks(dir)
		say("OpenCode: your setup")
		for _, e := range ents {
			if slices.Contains(opencodeLeave, e.Name()) {
				say("  not copied: %s, the password of your own opencode server", e.Name())
				continue
			}
			plan.add(filepath.Join(dir, e.Name()), filepath.Join(".config/opencode", e.Name()), root, e.Name() == "plugins", nil)
		}
	}
	gitconfig := ""
	if g := filepath.Join(home, ".gitconfig"); isFile(g) && yes("Git: link your ~/.gitconfig, so that commits have your name?", true) {
		gitconfig = g
		say("Git: a link to %s, copied again at each `isolait profile push`", g)
		if inc, _ := exec.Command("git", "config", "--file", g, "--get-regexp", `^include(if\..*)?\.path$`).Output(); len(inc) > 0 {
			var files []string
			for _, l := range strings.Split(strings.TrimSpace(string(inc)), "\n") {
				_, f, _ := strings.Cut(l, " ")
				files = append(files, printable(f))
			}
			say("  it includes %s, which the sandbox does not have; link it too if your name is in there", strings.Join(files, ", "))
		}
	}
	noPrompts := yes("Turn permission prompts off in this profile? The sandbox is then the only guard.", false)
	if noPrompts {
		if err := plan.setKeys(".claude/settings.json", map[string]any{"permissions.defaultMode": "bypassPermissions",
			"skipDangerousModePermissionPrompt": true, "disableClaudeAiConnectors": true, "sandbox.enabled": false}); err != nil {
			return err
		}
		if it := plan.find(".config/opencode/opencode.json"); it != nil {
			var own json.RawMessage
			if readKey(it.src, "permission", &own); own != nil {
				say(`  this replaces "permission" of your opencode.json`)
			}
		}
		if err := plan.setKeys(".config/opencode/opencode.json", map[string]any{"permission": "allow"}); err != nil {
			return err
		}
		say("Permission prompts: off; the connectors of your Claude account (mail, documents, chat) are blocked")
		if it := plan.find(".config/opencode/opencode.jsonc"); it != nil {
			if b, _ := os.ReadFile(it.src); bytes.Contains(b, []byte(`"permission"`)) {
				say(`  your opencode.jsonc has "permission" of its own, which wins; change it in the new profile`)
			}
		}
	}
	makeDefault := name != profile.Default && yes(fmt.Sprintf("Use %s whenever no profile is named (now: %s)?", name, res.Profile), false)
	if makeDefault {
		say("Default profile: %s, set in %s", name, filepath.Join(p.GlobalDir, config.FileName))
	}
	if err != nil {
		return err
	}

	var small, big int64
	for _, it := range plan.items {
		if it.live {
			big += it.size
		} else {
			small += it.size
		}
	}
	fmt.Fprintf(w, "\nPlan for profile %s:\n%s\n", name, strings.Join(notes, "\n"))
	for i, s := range plan.skipped {
		if i == 10 {
			fmt.Fprintf(w, "  left out: %d more\n", len(plan.skipped)-i)
			break
		}
		fmt.Fprintf(w, "  left out: %s\n", printable(s))
	}
	fmt.Fprintf(w, "  %s for you to edit in %s\n  %s only in the sandbox's home %s\n", humanBytes(uint64(small)), declared, humanBytes(uint64(big)), live)
	fmt.Fprintln(w, "  network level: tool. Logins are not copied: log in once inside.")
	if claude || opencode {
		fmt.Fprintln(w, "  Copied settings, plugins and MCP servers may hold keys; the agent can read them.")
	}
	if !yes("Create it?", false) {
		if err == nil {
			err = errors.New("stopped; nothing was written")
		}
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	defer func() {
		if err != nil { // both were absent above, so they are ours
			for _, dir := range []string{declared, live} {
				os.RemoveAll(dir)
				os.Remove(filepath.Dir(dir)) // only when nothing else is in it
			}
		}
	}()
	if err := plan.create(ctx, p, name, gitconfig, noPrompts); err != nil {
		return err
	}
	if makeDefault {
		if err := writeDefaultProfile(p, name); err != nil {
			return err
		}
	}
	start := "isolait start"
	if name != profile.Default && !makeDefault {
		start += " --profile " + name
	}
	fmt.Fprintf(w, "created profile %s; start it in a project with `%s claude` (or opencode)\n", name, start)
	return nil
}

// create writes the declared part, seeds the live home from it as a first start would, and adds what is live only.
func (pl *setupPlan) create(ctx context.Context, p config.Paths, name, gitconfig string, noPrompts bool) error {
	dh := profile.DeclaredHome(p.GlobalDir, name)
	if err := os.MkdirAll(dh, 0o755); err != nil {
		return err
	}
	toml := append(profile.SeedText(), "egress = \"tool\"   # also when the global config opens more\n"...)
	if noPrompts {
		toml = append(toml, "egress_deny = [\"mcp-proxy.anthropic.com\"]   # the connectors of the Claude account\n"...)
	}
	if err := profile.WriteAtomic(profile.ProfileToml(p.GlobalDir, name), toml, 0o644); err != nil {
		return err
	}
	if gitconfig != "" {
		if err := os.Symlink(gitconfig, filepath.Join(dh, ".gitconfig")); err != nil {
			return err
		}
	}
	put := func(live bool, home string) error {
		for _, it := range pl.items {
			if it.live != live {
				continue
			}
			if ctx.Err() != nil {
				return errors.New("stopped; the new profile was removed")
			}
			if err := it.write(home); err != nil {
				return err
			}
		}
		return nil
	}
	if err := put(false, dh); err != nil {
		return err
	}
	if err := profile.Ensure(p.GlobalDir, p.StateDir, name); err != nil {
		return err
	}
	skel, err := sandbox.SkelFiles(sandbox.SkelDir)
	if err != nil {
		return err
	}
	lh := profile.LiveHome(p.StateDir, name)
	if _, err := profile.Seed(lh, profile.ManifestPath(p.StateDir, name), skel, []profile.Source{{Dir: profile.DeclaredDir(p.GlobalDir, name)}}, pl.pol); err != nil {
		return err
	}
	return put(true, lh)
}

// writeDefaultProfile sets `profile` in the global config, through a symlink if it is one.
func writeDefaultProfile(p config.Paths, name string) error {
	file := filepath.Join(p.GlobalDir, config.FileName)
	if real, err := filepath.EvalSymlinks(file); err == nil {
		file = real
	}
	old, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	mode := fs.FileMode(0o644)
	if fi, err := os.Stat(file); err == nil {
		mode = fi.Mode().Perm()
	}
	b := setProfileKey(old, name)
	if l, err := config.Parse(file, b); err != nil || l.Profile == nil || *l.Profile != name {
		return fmt.Errorf("could not set the default profile in %s; add `profile = %q` at its top yourself", file, name)
	}
	return profile.WriteAtomic(file, b, mode)
}

// readKey decodes one top-level key of a JSON file into v; a missing file or key leaves v empty.
func readKey(file, key string, v any) {
	top := map[string]json.RawMessage{}
	if b, err := os.ReadFile(file); err == nil && json.Unmarshal(b, &top) == nil && top[key] != nil {
		_ = json.Unmarshal(top[key], v)
	}
}

func isFile(path string) bool { fi, err := os.Stat(path); return err == nil && fi.Mode().IsRegular() }
