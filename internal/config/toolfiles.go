package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode"

	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/profile"
)

// ToolsDir is the directory in the global one with a file for each tool that a command or a granted request defined.
const ToolsDir = "tools"

func (r Result) toolFile(name string) string { return filepath.Join(r.globalDir, ToolsDir, name) }

// toolFile is what such a file holds: the table that the global config takes, for the tool of the file's name.
type toolFile struct {
	SecretTool map[string]SecretToolLayer `toml:"secret_tool"`
}

func parseToolFile(src, name string, data []byte, delay *string) (SecretToolLayer, error) {
	var f toolFile
	if err := decode(src, data, &f); err != nil {
		return SecretToolLayer{}, err
	}
	l, ok := f.SecretTool[name]
	if !ok || len(f.SecretTool) != 1 {
		return l, fmt.Errorf("%s: it must have the table [secret_tool.%s] and no other", src, name)
	}
	return l, Layer{SecretTool: f.SecretTool, AnswerDelay: delay}.validateTools(src)
}

// readToolFiles reads the definitions; delay is answer_delay of the global config. One that is broken is left out with a warning: it must not stop every session.
func readToolFiles(globalDir string, delay *string) (tools map[string]SecretToolLayer, bad map[string]string, warn []string) {
	dir := filepath.Join(globalDir, ToolsDir)
	ents, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		warn = append(warn, fmt.Sprintf("the tools in %s are ignored: %v", dir, err))
	}
	tools, bad = map[string]SecretToolLayer{}, map[string]string{}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		file := filepath.Join(dir, e.Name())
		data, err := readRegular(file)
		if err == nil {
			var l SecretToolLayer
			if l, err = parseToolFile(file, e.Name(), data, delay); err == nil {
				tools[e.Name()] = l
				continue
			}
		}
		bad[e.Name()] = err.Error()
		warn = append(warn, fmt.Sprintf("the tool %s is left out, because its definition cannot be used: %v", e.Name(), err))
	}
	return tools, bad, warn
}

// ToolBroken is why the file of a tool cannot be used, or nil.
func (r Result) ToolBroken(name string) error {
	if why := r.toolBad[name]; why != "" {
		return fmt.Errorf("the definition of %s cannot be used; repair or delete the file: %s", name, why)
	}
	if _, err := r.catalog.Resolve(r.toolFiles[name].EgressProviders); err != nil {
		return fmt.Errorf("%s: %w", r.toolFile(name), err)
	}
	return nil
}

// ToolDraft is a definition that is not written yet.
type ToolDraft struct {
	Tool   SecretTool
	File   string
	Diff   []string // the keys that differ from what holds now, as lines
	Lines  []string // the whole definition
	layer  SecretToolLayer
	before string // the file as it was
	delay  *string
}

// ErrToolChanged says that the definition is not the one that the draft was made from.
var ErrToolChanged = errors.New("the definition changed meanwhile")

// DraftTool is the definition of a tool with settings, each of them "KEY = VALUE" as in [secret_tool.NAME], in place of the
// present values of these keys.
func (r Result) DraftTool(name string, settings []string) (ToolDraft, error) {
	d := ToolDraft{File: r.toolFile(name)}
	if err := r.ToolBroken(name); err != nil {
		return d, err
	}
	var set SecretToolLayer
	for _, s := range settings {
		if strings.ContainsFunc(s, func(c rune) bool { return unicode.IsControl(c) || unicode.Is(unicode.Cf, c) }) {
			return d, errors.New("a setting must be one line of plain text")
		}
		var one SecretToolLayer
		if err := decode("the setting", []byte(s), &one); err != nil {
			return d, err
		}
		if len(one.lines()) == 0 {
			return d, fmt.Errorf("%q sets nothing; a setting is KEY = VALUE", s)
		}
		set = over(set, one)
	}
	for _, t := range r.tiers {
		if g, ok := t.layer.SecretTool[name]; ok {
			for _, k := range g.keys() {
				if slices.Contains(set.keys(), k) {
					return d, fmt.Errorf("%s has %s in [secret_tool.%s], which wins; it can only be changed there", t.file, k, name)
				}
			}
		}
	}
	data, err := readRegular(d.File)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return d, err
	}
	d.before, d.delay = string(data), r.answerDelay
	d.layer = over(r.toolFiles[name], set)
	if err := (Layer{SecretTool: map[string]SecretToolLayer{name: d.layer}, AnswerDelay: r.answerDelay}).validateTools("the definition"); err != nil {
		return d, err
	}
	if _, err := r.catalog.Resolve(d.layer.EgressProviders); err != nil {
		return d, err
	}
	for _, e := range d.layer.EgressAllow {
		rule, err := netd.ParseRule(e)
		if err == nil {
			err = netd.CheckAllowEntry(rule, r.Config.Egress.WildcardsOK)
		}
		if err != nil {
			return d, err
		}
	}
	now, next := r.toolLayer(name), over(r.toolLayer(name), set)
	for _, l := range now.lines() {
		if !slices.Contains(next.lines(), l) {
			d.Diff = append(d.Diff, "- "+l)
		}
	}
	for _, l := range next.lines() {
		if !slices.Contains(now.lines(), l) {
			d.Diff = append(d.Diff, "+ "+l)
		}
	}
	d.Lines = next.lines()
	after := r
	after.toolFiles = map[string]SecretToolLayer{name: d.layer}
	tools, _, _, err := after.SecretTools()
	d.Tool = tools[name]
	return d, err
}

// toolLayer is the whole definition that holds now.
func (r Result) toolLayer(name string) SecretToolLayer {
	l := over(shippedTools[name], r.toolFiles[name])
	for _, t := range r.tiers {
		l = over(l, t.layer.SecretTool[name])
	}
	return l
}

// ToolLines is the definition of a known tool that holds now, a line for each key.
func (r Result) ToolLines(name string) []string { return r.toolLayer(name).lines() }

// Write writes the draft, or ErrToolChanged when the file is not what it was.
func (d ToolDraft) Write() error {
	dir := filepath.Dir(d.File)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	lock, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	data, err := readRegular(d.File)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if string(data) != d.before {
		return ErrToolChanged
	}
	name := filepath.Base(d.File)
	text := "# Written by isolait for `isolait allow tool " + name + "`. You can edit it; to drop the tool, delete this file.\n[secret_tool." + tomlKey(name) + "]\n" + strings.Join(d.layer.lines(), "\n") + "\n"
	if _, err := parseToolFile(d.File, name, []byte(text), d.delay); err != nil {
		return err
	}
	return profile.WriteAtomic(d.File, []byte(text), 0o600)
}

func tomlKey(s string) string { // a name can have dots in it
	k, _, _ := strings.Cut(Line(s, 0), " = ")
	return k
}

// fields are the keys that l sets, in the order of the documentation.
func (l SecretToolLayer) fields() (out []struct {
	key string
	val any
}) {
	add := func(key string, set bool, val any) {
		if set {
			out = append(out, struct {
				key string
				val any
			}{key, val})
		}
	}
	add("secret_env", l.SecretEnv != nil, l.SecretEnv)
	add("files", l.Files != nil, l.Files)
	add("ssh_agent", l.SSHAgent != nil, l.SSHAgent)
	add("egress_providers", l.EgressProviders != nil, l.EgressProviders)
	add("egress_allow", l.EgressAllow != nil, l.EgressAllow)
	add("refuse", l.Refuse != nil, l.Refuse)
	add("idle", l.Idle != nil, l.Idle)
	add("max", l.Max != nil, l.Max)
	add("answer", l.Answer != nil, l.Answer)
	return out
}

func (l SecretToolLayer) lines() (out []string) {
	for _, f := range l.fields() {
		out = append(out, Line(f.key, f.val))
	}
	return out
}

func (l SecretToolLayer) keys() (out []string) {
	for _, f := range l.fields() {
		out = append(out, f.key)
	}
	return out
}
