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
	"time"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/mounts"
	"github.com/H3mul/isolait/internal/review"
	"github.com/H3mul/isolait/internal/trust"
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
	if err != nil {
		return config.Defaults()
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
		say(fmt.Sprintf("snapshot: saving %s for the first time, which may take up to %s; Ctrl-C skips it", dir, strings.TrimSuffix(snapshotFirst.String(), "0s")))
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
		line := fmt.Sprintf("snapshot: saved, %s on disk, and as much again for every other project; delete it with `isolait workspace forget`, "+
			"turn snapshots off with snapshots = \"off\" in `isolait workspace edit`", humanBytes(r.Size))
		if r.NoRemote {
			line += "; no remote has this project's history, so all of it was copied"
		}
		say(line)
	case r.Added > snapshotGrowth:
		say(fmt.Sprintf("snapshot: it grew by %s; the largest new files: %s", humanBytes(r.Added), orNone(r.Largest)))
	}
}
