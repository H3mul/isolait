package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/mounts"
	"github.com/H3mul/isolait/internal/netd"
	"github.com/H3mul/isolait/internal/review"
	"github.com/H3mul/isolait/internal/trust"
	"github.com/spf13/cobra"
)

// reviewStore returns the record of the project at dir. files are the user's guard_files for it.
func reviewStore(p config.Paths, dir string, files []string) (*review.Store, error) {
	real, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if real, err = filepath.EvalSymlinks(real); err != nil {
		return nil, err
	}
	git, _ := exec.LookPath("git")
	home, _ := os.UserHomeDir()
	return review.Open(p.StateDir, config.ProjectID(real), real, mounts.Guard{Files: files, Git: git, Home: home})
}

// recordProject records dir before an agent can write to it, the first time it is mounted, and returns what the start
// says about it. A record that fails does not stop the session.
func recordProject(p config.Paths, dir string, files []string, egress config.EgressConfig, skip bool, progress func(string)) string {
	s, err := reviewStore(p, dir, files)
	if err == nil {
		err = s.Begin(skip, func(hosts []string) bool { return reaches(egress, hosts) }, func() {
			progress("recording the project's present state for `isolait review`")
		})
	}
	switch {
	case err == nil:
		return ""
	case errors.Is(err, review.ErrNoGit):
		return fmt.Sprintf("%s is not tracked by git: there is no review of what the agent changes and no way back to what it deletes, and folders with build output are not held back; using git is recommended", dir)
	}
	return fmt.Sprintf("there is no record of %s from before the first session (%v): `isolait review` lists everything in it until you accept that with --done", dir, err)
}

// holdFolders finds the folders of dir that git ignores, which the session keeps to itself, and what it has to say about
// others. Without git nothing is held; the line about the missing review says so.
func holdFolders(p config.Paths, dir string, files []string) (daemon.Hold, []string) {
	s, err := reviewStore(p, dir, files)
	if err != nil {
		return daemon.Hold{}, nil // no git: said by recordProject
	}
	folders, notes, err := s.Folders()
	if errors.Is(err, review.ErrNoGit) {
		return daemon.Hold{}, nil
	}
	if err != nil {
		return daemon.Hold{}, []string{fmt.Sprintf("folders that git ignores in %s are not held, what the agent writes there reaches the host: %v", dir, err)}
	}
	return daemon.Hold{Dir: s.HeldDir(), Folders: folders}, notes
}

// reaches reports whether a session with this policy can connect to one of hosts.
func reaches(e config.EgressConfig, hosts []string) bool {
	if e.Level == string(netd.LevelInternet) || e.Level == string(netd.LevelLan) {
		return true
	}
	for _, a := range e.Allow {
		r, err := netd.ParseRule(a)
		for _, h := range hosts {
			if err == nil && r.IsName() && r.MatchName(h) {
				return true
			}
		}
	}
	return false
}

// reviewSummary is one line about dir for `isolait status` and the end of a session, or "" when there is no record.
func reviewSummary(p config.Paths, dir string) string {
	s, err := reviewStore(p, dir, nil)
	if err != nil || !s.Exists() {
		return ""
	}
	r, err := s.Compare(false)
	switch {
	case err != nil:
		return "not possible: " + review.Printable(err.Error())
	case !r.Known:
		return "nothing was ever reviewed (isolait review)"
	case r.Clean():
		return "nothing changed since the last review"
	}
	line := fmt.Sprintf("%d changed files", len(r.Changes))
	if n := len(r.Refs); n > 0 {
		line += fmt.Sprintf(", %d branches or tags", n)
	}
	line += fmt.Sprintf(" in %d sessions since the last review (isolait review)", r.Sessions)
	if len(r.Bad) > 0 {
		line = "WARNING: git's own data was tampered with; " + line
	}
	return line
}

func reviewCmd(d deps) *cobra.Command {
	var done bool
	c := &cobra.Command{
		Use: "review [DIR]", Short: "Show everything that changed in a project since you last reviewed it", Args: cobra.MaximumNArgs(1),
		Long: "Compares the project in DIR (default: the current directory) with a record isolait keeps outside the sandbox:\n" +
			"file contents, branches, tags, new commits, and the files your own tools run, also inside .git. It does not trust\n" +
			"the project's git settings and ignore rules, which the agent can change. The record stays where it is until\n" +
			"`isolait review --done` accepts the state that was shown last.",
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			s, err := reviewStore(p, dir, guardFiles(p, dir))
			if err != nil {
				return err
			}
			if !s.Exists() {
				return fmt.Errorf("no session has run in %s, so there is nothing to compare with; give the directory a session was started in", dir)
			}
			if done {
				st, err := s.Accept()
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "reviewed: the state shown at %s\n", st.Taken.Local().Format("2006-01-02 15:04:05"))
				return nil
			}
			r, err := s.Compare(true)
			if err != nil {
				return errors.New(review.Printable(err.Error()))
			}
			w := cmd.OutOrStdout()
			fmt.Fprint(w, r)
			if !r.Clean() {
				fmt.Fprintln(w, "`isolait review --done` accepts the state shown here")
			}
			return nil
		},
	}
	c.Flags().BoolVar(&done, "done", false, "accept the state that was shown last")
	return c
}

// guardFiles returns the guard_files that apply in dir, or none when its configuration does not load.
func guardFiles(p config.Paths, dir string) []string {
	res, err := config.Load(p, dir, config.Layer{}, trust.Open(p.StateDir))
	if err != nil {
		return nil
	}
	return res.Config.GuardFiles
}

// reviewEnd prints the line about a project after its session has ended.
func reviewEnd(cmd *cobra.Command, d deps, base string, st daemon.Status) {
	p, err := d.paths()
	if err != nil {
		return
	}
	for i := 0; i < 100; i++ { // what the agent left running can still write until the session is gone
		if _, err := daemon.Query(base, st.ID); err != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, m := range st.Mounts {
		if l := reviewSummary(p, m.Src); m.Mode == "rw" && l != "" {
			fmt.Fprintf(cmd.ErrOrStderr(), "review %s: %s\n", m.Path, l)
		}
	}
}
