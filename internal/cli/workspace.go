package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"text/tabwriter"
	"unicode/utf8"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/profile"
	toml "github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"
)

// workspaceCmd manages the user's policy files: settings for one project that live outside it, where neither the
// repository nor a sandbox can write.
func workspaceCmd(d deps) *cobra.Command {
	cmd := &cobra.Command{Use: "workspace", Short: "Manage your own settings for one project, kept outside the project", Args: cobra.NoArgs}
	cmd.AddCommand(workspaceEditCmd(d), workspaceListCmd(d))
	return cmd
}

func workspaceEditCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "edit [DIR]", Short: "Open the policy file of a project in $EDITOR (prints its path when $EDITOR is unset)", Args: cobra.MaximumNArgs(1),
		Long: "Opens your policy file for the project in DIR (default: the current directory), creating it when missing.\n" +
			"It applies to sessions started in exactly that directory, needs no `isolait trust`, wins over the project's\n" +
			".isolait/config, and may hold what that file may not: private addresses, the level lan, inherit_path, inherit_env,\n" +
			"allow_userns and egress_tool_providers.",
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			file, real, err := config.PolicyPath(p.GlobalDir, dir)
			if err != nil {
				return err
			}
			if fi, err := os.Stat(real); err != nil || !fi.IsDir() {
				return fmt.Errorf("%s is not a directory", real)
			}
			if _, err := os.Lstat(file); errors.Is(err, os.ErrNotExist) {
				if !utf8.ValidString(real) {
					return fmt.Errorf("%q is not valid UTF-8, so a policy file cannot name it", real)
				}
				b, err := toml.Marshal(map[string]string{"path": real})
				if err != nil {
					return err
				}
				if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
					return err
				}
				if err := profile.WriteAtomic(file, b, 0o644); err != nil {
					return err
				}
			}
			if err := openInEditor(cmd, file); err != nil {
				return err
			}
			b, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			_, err = config.ParsePolicy(file, real, b) // say now what the next start would refuse
			return err
		},
	}
}

func workspaceListCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "list", Short: "List your policy files, the project each is for and whether it still exists", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := d.paths()
			if err != nil {
				return err
			}
			files, err := config.Policies(p.GlobalDir)
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "PROJECT\tSTATE\tFILE")
			for _, f := range files {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", orNone(nonEmpty(f.Path)), f.State, f.File)
			}
			return tw.Flush()
		},
	}
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}
