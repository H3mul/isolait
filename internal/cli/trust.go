package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/keeper"
	"github.com/H3mul/isolait/internal/relay"
	"github.com/H3mul/isolait/internal/trust"
	"github.com/spf13/cobra"
)

// securityBlock lists the keys of a workspace config that decide what the sandbox can reach or run with, so the reviewer
// sees them before trusting the file. The block is marked with ">" so it stands out from the file itself.
func securityBlock(l config.Layer) string {
	var lines []string
	add := func(key, value string) { lines = append(lines, fmt.Sprintf("> %-13s %s", key, value)) }
	list := func(xs []string) string { return "[" + strings.Join(xs, ", ") + "]" }
	if l.Egress != nil {
		add("egress", fmt.Sprintf("%q", *l.Egress))
	}
	if len(l.EgressAllow) > 0 {
		add("egress_allow", list(l.EgressAllow))
	}
	if len(l.EgressDeny) > 0 {
		add("egress_deny", list(l.EgressDeny))
	}
	if len(l.EgressProviders) > 0 {
		add("egress_providers", list(l.EgressProviders))
	}
	if l.Profile != nil {
		add("profile", fmt.Sprintf("%q", *l.Profile))
	}
	if len(l.Tools) > 0 {
		add("tools", list(l.Tools))
	}
	if len(l.Env) > 0 {
		add("env", list(l.Env))
	}
	if len(lines) == 0 {
		return "> security-relevant keys (egress, profile, tools, env): none set\n"
	}
	return "> security-relevant keys (egress, profile, tools, env):\n" + strings.Join(lines, "\n") + "\n"
}

// trustCmd approves the exact content of a workspace's .isolait/config. paths is injectable for tests.
func trustCmd(paths func() (config.Paths, error)) *cobra.Command {
	return &cobra.Command{
		Use:   "trust [workspace]",
		Short: "Trust the current content of a workspace's .isolait/config",
		Long: "Records the SHA-256 of the workspace's .isolait/config so its settings apply on the next start.\n" +
			"Trust is bound to the exact content: any change makes the file untrusted again.\n" +
			"The file is printed first so you can see what you are trusting.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			abs, err := filepath.Abs(dir)
			if err != nil {
				return err
			}
			p, err := paths()
			if err != nil {
				return err
			}
			path, data, err := config.ReadWorkspace(abs)
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("no %s/%s in %s: nothing to trust", config.WorkspaceDir, config.FileName, abs)
			}
			if err != nil {
				return err
			}
			l, err := config.ParseWorkspace(path, data) // never trust a file that would not load
			if err != nil {
				return err
			}
			sum := trust.Sum(data)
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "--- %s\n%s---\n", path, data)
			fmt.Fprint(out, securityBlock(l))
			if err := trust.Open(p.StateDir).Add(sum, path); err != nil {
				return err
			}
			_, err = fmt.Fprintf(out, "trusted sha256:%s\n", sum)
			return err
		},
	}
}

// trustAsk is the question whether to trust the config of a project as it is now.
type trustAsk struct {
	question attach.Question
	store    *trust.Store
	sum      string // of the bytes that the question shows
	path     string
}

// newTrustAsk returns nil when there is nothing to ask: no such file, or one whose content the user has said yes or no to.
func newTrustAsk(p config.Paths, dir string, flags config.Layer) (*trustAsk, error) {
	path, data, err := config.ReadWorkspace(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a := &trustAsk{store: trust.Open(p.StateDir), sum: trust.Sum(data), path: path}
	if known, err := a.store.Known(a.sum); known || err != nil {
		return nil, err
	}
	l, err := config.ParseWorkspace(path, data)
	if err != nil {
		return nil, err
	}
	res, err := config.Load(p, dir, flags, a.store)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimRight(string(data), "\r\n")+"\n\n"+strings.TrimRight(securityBlock(l), "\n"), "\n") {
		lines = append(lines, printable(strings.ReplaceAll(strings.TrimRight(l, "\r"), "\t", "    ")))
	}
	home, _ := os.UserHomeDir()
	a.question = attach.Question{ID: "trust", Title: "isolait trust " + agentenv.Quote(dir), Lines: lines, Guard: res.Config.AnswerDelay,
		Keeps: &attach.Group{Where: keeper.Tilde(filepath.Join(p.StateDir, "trust.json"), home), Lines: []string{"+ " + keeper.Tilde(path, home) + " with exactly this content"}}}
	return a, nil
}

// settle records the answer for the bytes that the user saw.
func (a *trustAsk) settle(yes bool) error {
	if yes {
		return a.store.Add(a.sum, a.path)
	}
	return a.store.Refuse(a.sum, a.path)
}

// here asks in the terminal of the command. Without one, or when it is too small, nobody is asked and the file stays ignored.
func (a *trustAsk) here(cmd *cobra.Command) error {
	in, _, err := terminalFiles(cmd)
	if err != nil {
		return nil
	}
	yes, err := relay.AskHere(in, a.question, a.question.Guard, func() bool { return true })
	if errors.Is(err, relay.ErrTooSmall) {
		return nil
	}
	if err != nil {
		return err
	}
	return a.settle(yes)
}
