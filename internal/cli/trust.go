package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/H3mul/isolait/internal/config"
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
