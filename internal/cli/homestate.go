package cli

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/profile"
	"github.com/H3mul/isolait/internal/session"
)

// homeRows classifies a persistent profile's live home against its declared part: the decision table of push, run
// as a dry run, so nothing is written. It is the same classification `profile diff` prints.
func homeRows(d deps, name string) ([]profile.Row, error) {
	return homeRowsAt(d, name, "", "")
}

// homeRowsAt classifies the home at live (with its manifest) against the profile's declared part; an empty live
// means the persistent live home of the profile.
func homeRowsAt(d deps, name, live, manifest string) ([]profile.Row, error) {
	c, err := contextOf(d, name)
	if err != nil {
		return nil, err
	}
	if live == "" {
		live, manifest = profile.LiveHome(c.paths.StateDir, name), profile.ManifestPath(c.paths.StateDir, name)
	}
	rows, _, err := profile.Sync(c.srcs, c.pol, live, manifest, profile.Options{})
	return rows, err
}

// profileHomePaths returns the live home and manifest of a session's profile: the runtime copy for an ephemeral
// session, else the persistent live home.
func profileHomePaths(d deps, base string, st daemon.Status) (live, manifest string) {
	if st.Ephemeral {
		dir := session.Dir(base, st.ID)
		return filepath.Join(dir, "home"), filepath.Join(dir, "manifest.json")
	}
	p, _ := d.paths()
	return profile.LiveHome(p.StateDir, st.Profile), profile.ManifestPath(p.StateDir, st.Profile)
}

// homeWord is the one-word state of a home for `list`: the most urgent state any path is in.
func homeWord(rows []profile.Row) string {
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.State] = true
	}
	switch {
	case seen[profile.StateConflict]:
		return "conflict"
	case seen[profile.StateNotComp]:
		return profile.StateNotComp
	case seen[profile.StateLiveOnly] || seen[profile.StateUndecl] || seen[profile.StateUndeclCh]:
		return "live-only"
	case seen[profile.StateBehind] || seen[profile.StateLinkSrc] || seen[profile.StateNew] || seen[profile.StateRestored]:
		return "behind"
	}
	return "in sync"
}

// homeSummary is the one-line divergence of a home for `status`, or "in sync".
func homeSummary(rows []profile.Row) string {
	counts := map[string]int{}
	var order []string
	label := map[string]string{
		profile.StateBehind:   "behind (declared changed)",
		profile.StateNew:      "behind (not in live)",
		profile.StateRestored: "behind (not in live)",
		profile.StateLinkSrc:  "link source changed",
		profile.StateLiveOnly: "live-only",
		profile.StateConflict: "conflict",
		profile.StateUndecl:   "undeclared",
		profile.StateUndeclCh: "undeclared",
		profile.StateNotComp:  "not comparable",
	}
	for _, r := range rows {
		l, ok := label[r.State]
		if !ok {
			continue // in sync
		}
		if counts[l] == 0 {
			order = append(order, l)
		}
		counts[l]++
	}
	if len(order) == 0 {
		return "in sync"
	}
	var parts []string
	for _, l := range order {
		parts = append(parts, fmt.Sprintf("%d %s", counts[l], l))
	}
	return strings.Join(parts, ", ")
}

// homeStatusLine is the divergence summary for status, or why it could not be computed (status never fails on it).
func homeStatusLine(d deps, name, live, manifest string) string {
	rows, err := homeRowsAt(d, name, live, manifest)
	if err != nil {
		return "unavailable (" + err.Error() + ")"
	}
	return homeSummary(rows)
}
