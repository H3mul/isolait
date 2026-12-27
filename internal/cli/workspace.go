package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"text/tabwriter"
	"unicode/utf8"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/held"
	"github.com/H3mul/isolait/internal/profile"
	toml "github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"
)

// workspaceCmd manages the user's policy files: settings for one project that live outside it, where neither the
// repository nor a sandbox can write.
func workspaceCmd(d deps) *cobra.Command {
	cmd := &cobra.Command{Use: "workspace", Short: "Manage your own settings for one project, kept outside the project", Args: cobra.NoArgs}
	cmd.AddCommand(workspaceEditCmd(d), workspaceListCmd(d), workspaceForgetCmd(d), workspaceSnapshotsCmd(d), workspaceRestoreCmd(d), workspaceSavedCmd(d))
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
		Use: "list", Short: "List your policy files, and what isolait keeps about each project", Args: cobra.NoArgs,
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
			dirs, _ := filepath.Glob(filepath.Join(p.StateDir, "workspaces", "*", "path"))
			var total [3]uint64
			for i, f := range dirs {
				if i == 0 {
					fmt.Fprintln(tw, "\nPROJECT\tSTATE\tREVIEW RECORD\tHELD FOLDERS\tSNAPSHOTS")
				}
				b, _ := os.ReadFile(f)
				state := "ok"
				if _, err := os.Stat(string(b)); errors.Is(err, os.ErrNotExist) {
					state = "missing"
				}
				dir := filepath.Dir(f)
				var size [3]uint64
				for i, n := range []string{"review", "held", "snapshots"} {
					size[i] = treeSize(filepath.Join(dir, n))
					total[i] += size[i]
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", printable(string(b)), state, humanBytes(size[0]), humanBytes(size[1]), humanBytes(size[2]))
			}
			if len(dirs) > 0 {
				fmt.Fprintf(tw, "total\t\t%s\t%s\t%s\n", humanBytes(total[0]), humanBytes(total[1]), humanBytes(total[2]))
			}
			return tw.Flush()
		},
	}
}

func treeSize(dir string) (n uint64) {
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				n += uint64(fi.Size())
			}
		}
		return nil
	})
	return n
}

func workspaceForgetCmd(d deps) *cobra.Command {
	var yes bool
	c := &cobra.Command{
		Use: "forget DIR [--yes]", Short: "Delete what isolait keeps about a project: the review record, the held folders, the snapshots and what was saved with --save", Args: cobra.ExactArgs(1),
		Long: "Deletes the review record of the project in DIR, what sessions wrote into its held folders, its snapshots and the\n" +
			"changes that commands with --save keep. The project\n" +
			"itself and your policy file for it stay. The next session records the project as it is then. DIR may be gone already.",
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := d.paths()
			if err != nil {
				return err
			}
			base, err := d.runtime()
			if err != nil {
				return err
			}
			real, err := filepath.Abs(args[0])
			if err != nil {
				return err
			}
			if r, err := filepath.EvalSymlinks(real); err == nil {
				real = r
			}
			dir := filepath.Join(p.StateDir, "workspaces", config.ProjectID(real))
			saved := filepath.Join(p.GlobalDir, config.PolicyDir, config.ProjectID(real), config.SavedName)
			_, noSaved := os.Lstat(saved)
			if _, err := os.Stat(dir); err != nil && noSaved != nil {
				return fmt.Errorf("isolait keeps nothing about %s", real)
			}
			es, err := daemon.List(base)
			if err != nil {
				return err
			}
			for _, e := range es {
				if e.Status == nil {
					return fmt.Errorf("session %s does not answer; stop it first", e.ID)
				}
				for _, m := range e.Status.Mounts {
					if m.Src == real {
						return fmt.Errorf("session %s is running in %s; stop it first", e.ID, real)
					}
				}
			}
			if held.Busy(filepath.Join(dir, "held")) {
				return fmt.Errorf("a session still uses the held folders of %s", real)
			}
			w := cmd.OutOrStdout()
			written, _ := held.Paths(filepath.Join(dir, "held"))
			fmt.Fprintf(w, "review record  %s\nheld folders   %s  %s\nsnapshots      %s\n", humanBytes(treeSize(filepath.Join(dir, "review"))), humanBytes(treeSize(filepath.Join(dir, "held"))),
				printable(orNone(written)), humanBytes(treeSize(filepath.Join(dir, "snapshots"))))
			if noSaved == nil {
				fmt.Fprintf(w, "saved changes  %s\n", printable(saved))
			}
			if !yes {
				if yes, err = ask(cmd, "delete this? Changes that were not reviewed are not listed afterwards, and no earlier state can be restored."); err != nil {
					return err
				}
				if !yes {
					return errors.New("nothing was deleted")
				}
			}
			if err := held.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := os.Remove(saved); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			fmt.Fprintf(w, "forgot %s\n", real)
			return nil
		},
	}
	c.Flags().BoolVar(&yes, "yes", false, "delete without asking")
	return c
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}
