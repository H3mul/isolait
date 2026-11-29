package cli

import (
	"fmt"
	"strings"

	"github.com/H3mul/isolait/internal/profile"
)

// homeRows classifies a profile's live home against its declared part: the decision table of push, run as a dry
// run, so nothing is written. It is the same classification `profile diff` prints.
func homeRows(d deps, name string) ([]profile.Row, error) {
	c, err := contextOf(d, name)
	if err != nil {
		return nil, err
	}
	rows, _, err := profile.Sync(c.srcs, c.pol, profile.LiveHome(c.paths.StateDir, name), profile.ManifestPath(c.paths.StateDir, name), profile.Options{})
	return rows, err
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
	case seen[profile.StateLiveOnly]:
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
func homeStatusLine(d deps, name string) string {
	rows, err := homeRows(d, name)
	if err != nil {
		return "unavailable (" + err.Error() + ")"
	}
	return homeSummary(rows)
}
