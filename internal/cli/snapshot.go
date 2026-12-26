package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/mounts"
	"github.com/H3mul/isolait/internal/review"
	"github.com/H3mul/isolait/internal/trust"
	"github.com/spf13/cobra"
)

// how long a start waits for the first snapshot of a project and for a later one, and the growth worth a line
var (
	snapshotFirst, snapshotLater = 2 * time.Minute, 10 * time.Second
	snapshotGrowth               = uint64(100 << 20)
)

func snapshotStore(p config.Paths, dir string) (*review.Store, error) {
	real, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if r, err := filepath.EvalSymlinks(real); err == nil { // a deleted project still has its snapshots
		real = r
	}
	git, _ := exec.LookPath("git")
	home, _ := os.UserHomeDir()
	return review.OpenSnapshots(p.StateDir, config.ProjectID(real), real, mounts.Guard{Git: git, Home: home})
}

// snapshotSettings are the user's settings for a project that is mounted into a running session.
func snapshotSettings(p config.Paths, dir string) config.Config {
	res, err := config.Load(p, dir, config.Layer{}, trust.Open(p.StateDir))
	if err != nil { // the project's own file is broken: what the user set for all projects still counts
		if res, err = config.Load(p, "/", config.Layer{}, trust.Open(p.StateDir)); err != nil {
			return config.Defaults()
		}
	}
	return res.Config
}

// saveSnapshot saves the project in dir before an agent can write to it. Whatever goes wrong is said, and never stops
// the session.
func saveSnapshot(p config.Paths, dir string, c config.Config, say func(string)) {
	if c.Snapshots == "off" {
		return
	}
	noWayBack := func(why string) {
		say(fmt.Sprintf("warning: no snapshot of %s was made (%s): there is no way back to its present files if this session deletes them", dir, why))
	}
	s, err := snapshotStore(p, dir)
	if err != nil {
		noWayBack(err.Error())
		return
	}
	user, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(user, snapshotLater)
	defer cancel()
	s.Within(ctx)
	size, err := s.GitData()
	if errors.Is(err, review.ErrNoGit) {
		return // recordProject says it, together with what else needs git
	}
	if err != nil {
		noWayBack(err.Error())
		return
	}
	if limit := config.Bytes(c.SnapshotsAutoLimit); c.Snapshots == "auto" && size >= limit {
		say(fmt.Sprintf("snapshot: none of %s, its git data (%s) is over the limit of %s: there is no way back to its present files if this session deletes them; "+
			"to save it anyway, set snapshots = \"on\" in `isolait workspace edit`", dir, humanBytes(size), humanBytes(limit)))
		return
	}
	if l, err := s.Snapshots(); err == nil && len(l) == 0 {
		say(fmt.Sprintf("snapshot: saving the project's files for the first time; this may take up to %s, Ctrl-C skips it", strings.TrimSuffix(snapshotFirst.String(), "0s")))
		first, cancel := context.WithTimeout(user, snapshotFirst)
		defer cancel()
		ctx = first
	}
	r, err := s.Save(ctx)
	if err != nil {
		noWayBack(err.Error())
		return
	}
	for _, n := range r.Notes {
		say("warning: snapshot: " + n)
	}
	if len(r.NotSaved) > 0 {
		say("snapshot: not saved, because they are repositories of their own: " + strings.Join(r.NotSaved, ", "))
	}
	switch {
	case r.First:
		say(fmt.Sprintf("snapshot: saved, %s on disk; `isolait workspace list` shows the size for each project, `isolait workspace forget` deletes them, "+
			"snapshots = \"off\" in `isolait workspace edit` turns them off", humanBytes(r.Size)))
		if r.NoRemote {
			say("snapshot: no remote has this project's history, so all of it was copied")
		}
	case r.Added > snapshotGrowth:
		say(fmt.Sprintf("snapshot: it grew by %s; the largest new files: %s", humanBytes(r.Added), orNone(r.Largest)))
	}
}

func workspaceSnapshotsCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "snapshots [DIR]", Short: "List the saved states of a project", Args: cobra.MaximumNArgs(1),
		Long: "Lists the states of the project in DIR (default: the current directory) that starts have saved, the newest first.\n" +
			"Bring one back with `isolait workspace restore`. DIR may be gone already.",
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			s, err := snapshotStore(p, dir)
			if err != nil {
				return err
			}
			l, err := s.Snapshots()
			if err != nil {
				return err
			}
			if len(l) == 0 {
				return fmt.Errorf("there are no snapshots of %s; give the directory a session was started in", dir)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "SNAPSHOT\tTAKEN\tHEAD")
			for _, x := range l {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", x.ID, x.Taken.Local().Format("2006-01-02 15:04:05"), printable(strings.TrimPrefix(x.Head, "ref: refs/heads/")))
			}
			return tw.Flush()
		},
	}
}

func workspaceRestoreCmd(d deps) *cobra.Command {
	var project string
	c := &cobra.Command{
		Use: "restore SNAPSHOT DIR", Short: "Write a saved state of a project into a new directory", Args: cobra.ExactArgs(2),
		Long: "Writes SNAPSHOT, a name from `isolait workspace snapshots`, into DIR, which must not exist: a git repository with the\n" +
			"saved commits and the files as they were. The project itself is not changed; compare the two and copy back what you\n" +
			"need. No network is used.",
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := d.paths()
			if err != nil {
				return err
			}
			s, err := snapshotStore(p, project)
			if err != nil {
				return err
			}
			dir, err := filepath.Abs(args[1])
			if err != nil {
				return err
			}
			remote, notes, err := s.Restore(args[0], dir)
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("%s exists already; a snapshot is restored only into a new directory", dir)
			}
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "restored %s into %s\n", args[0], dir)
			for _, n := range notes {
				fmt.Fprintln(w, "warning:", printable(n))
			}
			if len(remote) > 0 {
				fmt.Fprintf(w, "branches that were not saved, because a remote had all of their commits: %s\n", printable(strings.Join(remote, ", ")))
			}
			fmt.Fprintln(w, "history that a remote had is not in it; `git fetch --unshallow` there brings it back")
			return nil
		},
	}
	c.Flags().StringVar(&project, "project", ".", "the project the snapshot is of")
	return c
}
