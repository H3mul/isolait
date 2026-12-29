package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/sandbox"
	"github.com/H3mul/isolait/internal/trust"
	"github.com/spf13/cobra"
)

// profileCmd manages home profiles: the declared part (the user's, under the config directory) and the live home
// (the sandbox's, under the state directory). Commands that take no NAME act on the profile the current directory
// would use, and say which one that is.
func profileCmd(d deps) *cobra.Command {
	cmd := &cobra.Command{Use: "profile", Short: "Manage home profiles (declared setups and their live homes)", Args: cobra.NoArgs}
	cmd.AddCommand(profileListCmd(d), profileShowCmd(d), profilePathCmd(d), profileSetupCmd(d), profileCreateCmd(d), profileEditCmd(d), profileDeleteCmd(d),
		profileDiffCmd(d), profilePushCmd(d), profilePullCmd(d), profileResetCmd(d))
	return cmd
}

// profileNameOf returns NAME, else the profile the current directory would use (flag, trusted workspace config,
// global config, default), printing which one it is.
func profileNameOf(cmd *cobra.Command, d deps, args []string) (string, error) {
	if len(args) > 0 {
		return args[0], nil
	}
	p, err := d.paths()
	if err != nil {
		return "", err
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	res, err := config.Load(p, wd, config.Layer{}, trust.Open(p.StateDir))
	if err != nil {
		return "", err
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "profile %s (%s)\n", res.Profile, res.ProfileSource)
	return res.Profile, nil
}

// profilesInUse lists the sessions that use a profile. A session that cannot be queried counts as using it: the
// check fails safe.
func profilesInUse(d deps, name string) ([]string, error) {
	base, err := d.runtime()
	if err != nil {
		return nil, err
	}
	es, err := daemon.List(base)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range es {
		if e.Status == nil || e.Status.Profile == name {
			ids = append(ids, e.ID)
		}
	}
	return ids, nil
}

func profileListCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "list", Short: "List profiles, whether they are declared, their live size and the sessions using them", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := d.paths()
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "PROFILE\tDECLARED\tLIVE\tSESSIONS")
			for _, n := range profileNames(p) {
				declared := "no"
				if profile.Exists(p.GlobalDir, n) {
					declared = "yes"
				}
				live := "-"
				if fi, err := os.Stat(profile.LiveDir(p.StateDir, n)); err == nil && fi.IsDir() {
					live = humanBytes(uint64(dirSize(profile.LiveHome(p.StateDir, n))))
				}
				ids, err := profilesInUse(d, n)
				if err != nil {
					return err
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%d\n", n, declared, live, len(ids))
			}
			return tw.Flush()
		},
	}
}

func profileShowCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "show [NAME]", Short: "Show a profile's paths, settings, links and merge rules", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := profileNameOf(cmd, d, args)
			if err != nil {
				return err
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			if err := profile.ValidName(name); err != nil {
				return err
			}
			if !profile.Exists(p.GlobalDir, name) && name != profile.Default {
				return fmt.Errorf("profile %q does not exist; create it with `isolait profile create %s`", name, name)
			}
			chain, err := config.ProfileChain(p.GlobalDir, name)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "profile      %s\ndeclared     %s\nlive         %s\n", name, profile.DeclaredDir(p.GlobalDir, name), profile.LiveHome(p.StateDir, name))
			res := config.Resolve(chainSettings(chain)...)
			fmt.Fprintf(w, "env          %s\ntools        %s\n", orNone(res.Env), orNone(res.Tools))
			for _, pf := range chain {
				if pf.Extends != "" {
					fmt.Fprintf(w, "extends      %s\n", pf.Extends)
				}
				for _, l := range pf.Source.Links {
					fmt.Fprintf(w, "link         %s <- %s\n", l.Dst, l.Src)
				}
				for _, m := range pf.Source.Merges {
					fmt.Fprintf(w, "merge        %s: %s\n", m.Path, strings.Join(m.Keys, ", "))
				}
			}
			return nil
		},
	}
}

func chainSettings(chain []config.ProfileFile) []config.Layer {
	var ls []config.Layer
	for _, pf := range chain {
		ls = append(ls, pf.Settings)
	}
	return ls
}

func profilePathCmd(d deps) *cobra.Command {
	var declared, live bool
	cmd := &cobra.Command{
		Use: "path [NAME]", Short: "Print a profile's declared or live directory (live by default)", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := profileNameOf(cmd, d, args)
			if err != nil {
				return err
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			if err := profile.ValidName(name); err != nil {
				return err
			}
			path := profile.LiveHome(p.StateDir, name)
			if declared {
				path = profile.DeclaredDir(p.GlobalDir, name)
			}
			fmt.Fprintln(cmd.OutOrStdout(), path)
			return nil
		},
	}
	cmd.Flags().BoolVar(&declared, "declared", false, "print the declared directory")
	cmd.Flags().BoolVar(&live, "live", false, "print the live home (the default)")
	cmd.MarkFlagsMutuallyExclusive("declared", "live")
	return cmd
}

func profileCreateCmd(d deps) *cobra.Command {
	var from string
	cmd := &cobra.Command{
		Use: "create NAME [--from P]", Short: "Create a profile's declared part, empty or copied from another profile", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := profile.ValidName(name); err != nil {
				return err
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			if profile.Exists(p.GlobalDir, name) {
				return fmt.Errorf("profile %q already exists", name)
			}
			dst := profile.DeclaredDir(p.GlobalDir, name)
			switch {
			case from != "" && profile.Exists(p.GlobalDir, from):
				if err := copyTree(profile.DeclaredDir(p.GlobalDir, from), dst); err != nil {
					os.RemoveAll(dst)
					return err
				}
			case from != "" && from != profile.Default:
				return fmt.Errorf("profile %q (--from) does not exist", from)
			default:
				// a new profile starts with the shipped provider defaults in its profile.toml; --from default before
				// the default profile's first use copies those
				if err := os.MkdirAll(profile.DeclaredHome(p.GlobalDir, name), 0o755); err != nil {
					return err
				}
				if err := profile.SeedNew(p.GlobalDir, name); err != nil {
					return err
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "created profile %s\n", name)
			return nil
		},
	}
	cmd.Flags().StringVar(&from, "from", "", "copy the declared part of this profile")
	return cmd
}

// copyTree copies a declared directory: regular files and directories, and symlinks as symlinks (links are
// resolved only on push).
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		switch {
		case de.IsDir():
			return os.MkdirAll(target, 0o755)
		case de.Type()&fs.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		case de.Type().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			fi, err := de.Info()
			if err != nil {
				return err
			}
			return profile.WriteAtomic(target, b, fi.Mode().Perm())
		}
		return nil
	})
}

func profileEditCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "edit [NAME]", Short: "Open a profile's declared directory in $EDITOR (prints its path when $EDITOR is unset)", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := profileNameOf(cmd, d, args)
			if err != nil {
				return err
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			if !profile.Exists(p.GlobalDir, name) {
				return fmt.Errorf("profile %q does not exist; create it with `isolait profile create %s`", name, name)
			}
			dir := profile.DeclaredDir(p.GlobalDir, name)
			if err := openInEditor(cmd, dir); err != nil {
				return err
			}
			printHint(cmd, d, name)
			return nil
		},
	}
}

// openInEditor opens path in $EDITOR and waits for it, or prints path when $EDITOR is unset.
func openInEditor(cmd *cobra.Command, path string) error {
	editor := os.Getenv("EDITOR")
	if editor == "" {
		fmt.Fprintln(cmd.OutOrStdout(), path)
		return nil
	}
	c := exec.Command("sh", "-c", editor+` "$0"`, path)
	c.Stdin, c.Stdout, c.Stderr = cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr()
	return c.Run()
}

func profileDeleteCmd(d deps) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use: "delete NAME [--yes]", Short: "Delete a profile's declared and live parts (not default; not while in use)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := profile.ValidName(name); err != nil {
				return err
			}
			if name == profile.Default {
				return errors.New("the default profile cannot be deleted")
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			ids, err := profilesInUse(d, name)
			if err != nil {
				return err
			}
			if len(ids) > 0 {
				return fmt.Errorf("profile %q is in use by session(s) %s; stop them first", name, strings.Join(ids, ", "))
			}
			if !yes {
				return fmt.Errorf("this deletes %s and %s; re-run with --yes", profile.DeclaredDir(p.GlobalDir, name), profile.LiveDir(p.StateDir, name))
			}
			for _, dir := range []string{profile.DeclaredDir(p.GlobalDir, name), profile.LiveDir(p.StateDir, name)} {
				if err := os.RemoveAll(dir); err != nil {
					return err
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "deleted profile %s\n", name)
			return nil
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "delete without asking")
	return cmd
}

// dirSize sums the regular file sizes below dir.
func dirSize(dir string) int64 {
	var n int64
	filepath.WalkDir(dir, func(_ string, de fs.DirEntry, err error) error {
		if err == nil && de.Type().IsRegular() {
			if fi, err := de.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

func sortedKeys(m map[string]bool) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func profileDiffCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "diff [NAME]", Short: "Show what a push would change: declared changes, live-only edits and conflicts (changes nothing)", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := profileNameOf(cmd, d, args)
			if err != nil {
				return err
			}
			return syncProfile(cmd, d, name, profile.Options{})
		},
	}
}

func profilePushCmd(d deps) *cobra.Command {
	var dryRun, yes bool
	var prefer string
	var del bool
	cmd := &cobra.Command{
		Use: "push [NAME] [--yes] [--delete] [--prefer declared|live]", Short: "Apply declared changes to the live home (a dry run unless --yes)", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if dryRun && yes {
				return fmt.Errorf("--dry-run and --yes contradict each other")
			}
			name, err := profileNameOf(cmd, d, args)
			if err != nil {
				return err
			}
			return syncProfile(cmd, d, name, profile.Options{Apply: yes, Prefer: prefer, Delete: del})
		},
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show the plan and change nothing (the default)")
	cmd.Flags().BoolVar(&yes, "yes", false, "apply the plan")
	cmd.Flags().BoolVar(&del, "delete", false, "also remove from the live home what is no longer declared and did not change")
	cmd.Flags().StringVar(&prefer, "prefer", "", "how to resolve a conflict: declared or live (keeps the live content)")
	return cmd
}

// profileContext is what the sync and reset commands need about a named, existing profile: its chain of declared
// sources and the link policy of this host.
type profileContext struct {
	paths config.Paths
	chain []config.ProfileFile
	srcs  []profile.Source
	pol   profile.Policy
}

func contextOf(d deps, name string) (profileContext, error) {
	var c profileContext
	p, err := d.paths()
	if err != nil {
		return c, err
	}
	c.paths = p
	if err := profile.ValidName(name); err != nil {
		return c, err
	}
	if !profile.Exists(p.GlobalDir, name) && name != profile.Default {
		return c, fmt.Errorf("profile %q does not exist; create it with `isolait profile create %s`", name, name)
	}
	if c.chain, err = config.ProfileChain(p.GlobalDir, name); err != nil {
		return c, err
	}
	c.srcs = make([]profile.Source, len(c.chain))
	for i, pf := range c.chain {
		c.srcs[i] = pf.Source
	}
	base, err := d.runtime()
	if err != nil {
		return c, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return c, err
	}
	wd, _ := os.Getwd()
	res, err := config.Load(p, wd, config.Layer{}, trust.Open(p.StateDir))
	if err != nil {
		return c, err
	}
	c.pol = profile.Policy{HostHome: home, Protect: []string{p.GlobalDir, p.StateDir, base}, Allow: res.Config.AllowSensitiveLink}
	return c, nil
}

// syncProfile prints the decision table for a profile and, with o.Apply, applies it.
func syncProfile(cmd *cobra.Command, d deps, name string, o profile.Options) error {
	c, err := contextOf(d, name)
	if err != nil {
		return err
	}
	p := c.paths
	skel, err := sandbox.SkelFiles(sandbox.SkelDir)
	if err != nil {
		return err
	}
	o.Base = skel
	rows, warn, err := profile.Sync(c.srcs, c.pol, profile.LiveHome(p.StateDir, name), profile.ManifestPath(p.StateDir, name), o)
	if err != nil {
		return err
	}
	for _, w := range warn {
		fmt.Fprintln(cmd.ErrOrStderr(), "warning:", w)
	}
	w := cmd.OutOrStdout()
	if len(rows) == 0 {
		fmt.Fprintf(w, "profile %s: nothing declared, nothing live\n", name)
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PATH\tSTATE\tACTION")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Path, r.State, r.Action)
	}
	tw.Flush()
	for _, r := range rows {
		if r.Diff != "" {
			fmt.Fprintf(w, "\nconflict in %s (live -, declared +):\n%s\n", r.Path, r.Diff)
		}
	}
	has := func(state string) bool {
		return slices.ContainsFunc(rows, func(r profile.Row) bool { return r.State == state && r.Action == profile.ActKeep })
	}
	switch {
	case has(profile.StateUndecl):
		fmt.Fprintf(w, "what is no longer declared stays in the live home; `isolait profile push %s --delete` removes it\n", name)
	case has(profile.StateUndeclCh):
		fmt.Fprintf(w, "what is no longer declared and changed since stays; `isolait profile push %s --delete --prefer declared` removes it\n", name)
	}
	switch {
	case !o.Apply:
		flags := ""
		if o.Delete {
			flags = " --delete"
		}
		if o.Prefer != "" {
			flags += " --prefer " + o.Prefer
		}
		fmt.Fprintf(w, "dry run: nothing written; `isolait profile push %s%s --yes` applies it\n", name, flags)
	default:
		fmt.Fprintf(w, "profile %s pushed\n", name)
	}
	return nil
}

func profileResetCmd(d deps) *cobra.Command {
	var keep []string
	var yes bool
	cmd := &cobra.Command{
		Use: "reset NAME [--keep PATH...] [--yes]", Short: "Rebuild a profile's live home from its declared part (refused while in use)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			c, err := contextOf(d, name)
			if err != nil {
				return err
			}
			ids, err := profilesInUse(d, name)
			if err != nil {
				return err
			}
			if len(ids) > 0 {
				return fmt.Errorf("profile %q is in use by session(s) %s; stop them first", name, strings.Join(ids, ", "))
			}
			if !yes {
				return fmt.Errorf("reset rebuilds %s from the declared part; keep logins with --keep and re-run with --yes", profile.LiveHome(c.paths.StateDir, name))
			}
			skel, err := sandbox.SkelFiles(sandbox.SkelDir)
			if err != nil {
				return err
			}
			warn, err := profile.Reset(profile.LiveHome(c.paths.StateDir, name), profile.ManifestPath(c.paths.StateDir, name), keep, skel, c.srcs, c.pol)
			if err != nil {
				return err
			}
			for _, w := range warn {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning:", w)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "reset profile %s (kept: %s)\n", name, orNone(keep))
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&keep, "keep", nil, "keep this path of the live home across the reset (repeatable)")
	cmd.Flags().BoolVar(&yes, "yes", false, "reset without asking")
	return cmd
}

func profilePullCmd(d deps) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use: "pull NAME PATH... [--force]", Short: "Copy live files (or merge-json keys) into the declared part", Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := profile.ValidName(name); err != nil {
				return err
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			if !profile.Exists(p.GlobalDir, name) {
				return fmt.Errorf("profile %q does not exist; create it with `isolait profile create %s`", name, name)
			}
			chain, err := config.ProfileChain(p.GlobalDir, name)
			if err != nil {
				return err
			}
			var merges []profile.Merge
			for _, pf := range chain {
				merges = append(merges, pf.Source.Merges...)
			}
			done, err := profile.Pull(profile.DeclaredHome(p.GlobalDir, name), profile.LiveHome(p.StateDir, name),
				profile.ManifestPath(p.StateDir, name), merges, chain[len(chain)-1].Source.Links, args[1:], force)
			for _, r := range done {
				fmt.Fprintf(cmd.OutOrStdout(), "pulled %s into the declared part of %s\n", r, name)
			}
			if err == nil && len(done) > 0 {
				printHint(cmd, d, name)
			}
			return err
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "pull a file that looks like a credential, or one over 1 MiB")
	return cmd
}

// profileHint is the reminder to push, or "" when the declared part did not change since the last push.
func profileHint(p config.Paths, name string) (string, error) {
	chain, err := config.ProfileChain(p.GlobalDir, name)
	if err != nil {
		return "", err
	}
	srcs := make([]profile.Source, len(chain))
	for i, pf := range chain {
		srcs[i] = pf.Source
	}
	stale, err := profile.OutOfDate(profile.ManifestPath(p.StateDir, name), srcs)
	if err != nil || !stale {
		return "", err
	}
	return fmt.Sprintf("profile %s: the declared part changed since the last push; run isolait profile push %s", name, name), nil
}

// printHint prints the reminder unless the global config says hints = false. It never fails the command.
func printHint(cmd *cobra.Command, d deps, name string) {
	p, err := d.paths()
	if err != nil {
		return
	}
	wd, _ := os.Getwd()
	res, err := config.Load(p, wd, config.Layer{}, trust.Open(p.StateDir))
	if err != nil || !res.Config.Hints {
		return
	}
	if h, err := profileHint(p, name); err == nil && h != "" {
		fmt.Fprintln(cmd.ErrOrStderr(), h)
	}
}
