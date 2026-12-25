package profile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// States and actions of the decision table (see Decide). A row carries one of each.
const (
	StateInSync   = "in sync"
	StateBehind   = "behind"
	StateLinkSrc  = "link source changed"
	StateLiveOnly = "live-only"
	StateConflict = "conflict"
	StateRestored = "restored"
	StateNew      = "new"
	StateUndecl   = "undeclared"
	StateNotComp  = "not comparable" // the live path is not a readable regular file within the size limit
	ActNone       = "none"
	ActRecord     = "record" // the manifest records the declared content as applied; the live file is already right
	ActCreate     = "create"
	ActUpdate     = "update"
	ActKeep       = "keep"
	ActConflict   = "conflict"
)

// Decide is the decision table of push for one managed path (a file, or one key of a merge-json file). l, a and d
// are the hashes of the live content, of the content last applied (the manifest) and of the declared content; ""
// means absent. link marks content that comes from a link. Rows: see docs/security-tests.md (home-profiles 4.2).
func Decide(l, a, d string, link bool) (state, action string) {
	switch {
	case d == "" && a == "":
		return StateUndecl, ActNone
	case d == "":
		return StateUndecl, ActKeep // no longer declared: the live content stays
	case l == "" && a == "":
		return StateNew, ActCreate
	case l == "":
		return StateRestored, ActCreate // deleted inside the sandbox: recreated from the declared part
	case l == d:
		return StateInSync, ActRecord
	case a == "":
		return StateConflict, ActConflict // live exists and nothing was applied yet: both sides are new
	case l == a && d != a:
		if link {
			return StateLinkSrc, ActUpdate
		}
		return StateBehind, ActUpdate
	case l != a && d == a:
		return StateLiveOnly, ActKeep
	}
	return StateConflict, ActConflict
}

// Row is one line of a push or diff: a managed path (merge keys as "path#key"), its state and the action taken or
// planned. Diff is set for conflicts: the live content against the declared one.
type Row struct {
	Path   string
	State  string
	Action string
	Diff   string
}

// Options controls Sync. Apply false is a dry run. Prefer ("", "declared" or "live") resolves conflicts when applying.
type Options struct {
	Apply  bool
	Prefer string
	Base   map[string][]byte // the skeleton, used only when the home is seeded for the first time
}

// Sync compares the declared part of chain with the live home and, when o.Apply, applies the decision table. A home
// without a manifest is seeded (the first push). It returns the rows in path order.
func Sync(chain []Source, pol Policy, home, manifestPath string, o Options) ([]Row, []string, error) {
	if o.Prefer != "" && o.Prefer != "declared" && o.Prefer != "live" {
		return nil, nil, fmt.Errorf("--prefer must be declared or live, not %q", o.Prefer)
	}
	declared, warn, err := Declared(chain, pol)
	if err != nil {
		return nil, nil, err
	}
	if !seededAt(manifestPath) {
		rows, err := firstPush(chain, declared, home, manifestPath, pol, o)
		return rows, warn, err
	}
	m, err := LoadManifest(manifestPath)
	if err != nil {
		return nil, nil, err
	}
	merged := map[string]Merge{}
	for _, src := range chain {
		for _, mg := range src.Merges {
			merged[mg.Path] = mg
		}
	}
	var rows []Row
	paths := map[string]bool{}
	for rel := range declared {
		paths[rel] = true
	}
	for rel, a := range m.Files {
		if a.Keys == nil {
			paths[rel] = true
		}
	}
	for _, rel := range sortedPaths(paths) {
		if _, isMerge := merged[rel]; isMerge {
			continue
		}
		d, present := declared[rel]
		r, err := copyRow(home, rel, d, present, &m, o)
		if err != nil {
			return nil, nil, err
		}
		rows = append(rows, r)
	}
	mrows, err := mergeRows(home, merged, declared, &m, o)
	if err != nil {
		return nil, nil, err
	}
	rows = append(rows, mrows...)
	if o.Apply {
		if m.Fingerprint, err = Fingerprint(chain); err != nil {
			return nil, nil, err
		}
		if err := WriteManifest(manifestPath, m); err != nil {
			return nil, nil, err
		}
	}
	return rows, warn, nil
}

func seededAt(manifestPath string) bool {
	_, err := os.Lstat(manifestPath)
	return err == nil
}

// firstPush seeds an unseeded home (when applying) and reports what Seed does: it creates what is missing, sets the
// managed keys of a merge-json file, and keeps every other file that already exists.
func firstPush(chain []Source, declared map[string]Entry, home, manifestPath string, pol Policy, o Options) ([]Row, error) {
	var rows []Row
	merged := map[string]bool{}
	for _, src := range chain {
		for _, mg := range src.Merges {
			merged[mg.Path] = true
			want, err := mergedKeys(mg, declared[mg.Path].Data)
			if err != nil {
				return nil, err
			}
			live, err := liveObject(home, mg.Path, maxFile)
			if errors.Is(err, errNotComparable) {
				rows = append(rows, Row{Path: mg.Path, State: StateNotComp, Action: ActKeep})
				continue
			}
			if err != nil {
				return nil, err
			}
			for _, k := range sortedSet(keyset(want)) {
				r := Row{Path: mg.Path + "#" + k, State: StateNew, Action: ActCreate}
				if lv, ok := live[k]; ok {
					r.State, r.Action = StateBehind, ActUpdate
					if canonHash(lv) == canonHash(want[k]) {
						r.State, r.Action = StateInSync, ActNone
					}
				}
				rows = append(rows, r)
			}
		}
	}
	for _, rel := range sortedPaths(entryKeys(declared)) {
		if merged[rel] {
			continue
		}
		r := Row{Path: rel, State: StateNew, Action: ActCreate}
		live, err := readLive(home, rel, maxFile)
		switch {
		case errors.Is(err, errNotComparable):
			r.State, r.Action = StateNotComp, ActKeep
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return nil, err
		case err == nil && bytes.Equal(live, declared[rel].Data):
			r.State, r.Action = StateInSync, ActNone
		case err == nil:
			r.State, r.Action, r.Diff = StateConflict, ActKeep, lineDiff(live, declared[rel].Data)
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Path < rows[j].Path })
	if o.Apply {
		if _, err := Seed(home, manifestPath, o.Base, chain, pol); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

func copyRow(home, rel string, d Entry, present bool, m *Manifest, o Options) (Row, error) {
	live, err := readLive(home, rel, maxFile)
	notComparable := errors.Is(err, errNotComparable)
	if err != nil && !notComparable && !errors.Is(err, fs.ErrNotExist) {
		return Row{}, err
	}
	dh := ""
	if present {
		dh = Sum(d.Data)
	}
	lh := ""
	if err == nil {
		lh = Sum(live)
	}
	a := m.Files[rel].SHA256
	state, action := Decide(lh, a, dh, d.LinkSrc != "")
	if notComparable && present {
		state, action = StateNotComp, ActKeep
		if replaceable(home, rel, o) {
			action = ActUpdate
		}
	}
	r := Row{Path: rel, State: state, Action: action}
	if state == StateConflict {
		r.Diff = lineDiff(live, d.Data)
	}
	if o.Apply {
		if err := applyCopy(home, rel, d, dh, action, o.Prefer, m.Files); err != nil {
			return Row{}, err
		}
	}
	return r, nil
}

// applyCopy performs one copy row. A conflict is kept unless --prefer says which side wins; either way the
// manifest then records the declared content as applied (so a kept live edit reads as live-only afterwards).
func applyCopy(home, rel string, d Entry, dh, action, prefer string, files map[string]Applied) error {
	path := filepath.Join(home, rel)
	write := action == ActCreate || action == ActUpdate || (action == ActConflict && prefer == "declared")
	if write {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := WriteAtomic(path, d.Data, d.Mode); err != nil {
			return err
		}
	}
	if write || action == ActRecord || (action == ActConflict && prefer == "live") {
		files[rel] = Applied{SHA256: dh, LinkSrc: d.LinkSrc}
	}
	return nil
}

// mergeRows decides every managed key of every merge rule, and writes the keys that change.
func mergeRows(home string, merged map[string]Merge, declared map[string]Entry, m *Manifest, o Options) ([]Row, error) {
	var rows []Row
	var paths []string
	for p := range merged {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		mg := merged[p]
		want := map[string]json.RawMessage{}
		if d, ok := declared[p]; ok {
			var err error
			if want, err = mergedKeys(mg, d.Data); err != nil {
				return nil, err
			}
		}
		live, err := liveObject(home, p, maxFile)
		if errors.Is(err, errNotComparable) {
			if len(want) == 0 || !replaceable(home, p, o) {
				rows = append(rows, Row{Path: p, State: StateNotComp, Action: ActKeep})
				continue
			}
			live, err = nil, os.Remove(filepath.Join(home, p)) // created again below, with the managed keys
		}
		if err != nil {
			return nil, err
		}
		a := m.Files[p].Keys
		keys := map[string]bool{}
		for _, k := range mg.Keys {
			keys[k] = true
		}
		for k := range a {
			keys[k] = true
		}
		set := map[string]json.RawMessage{}
		newKeys := map[string]string{}
		for _, k := range sortedSet(keys) {
			dv, dok := want[k]
			dh := ""
			if dok {
				dh = canonHash(dv)
			}
			lv, lok := live[k]
			lh := ""
			if lok {
				lh = canonHash(lv)
			}
			state, action := Decide(lh, a[k], dh, false)
			if !dok && a[k] == "" {
				continue // not declared and never applied: nothing to say
			}
			r := Row{Path: p + "#" + k, State: state, Action: action}
			if state == StateConflict {
				r.Diff = lineDiff(canonical(lv, lok), canonical(dv, dok))
			}
			rows = append(rows, r)
			switch {
			case action == ActCreate || action == ActUpdate:
				set[k] = dv
				newKeys[k] = dh
			case action == ActRecord:
				newKeys[k] = dh
			case action == ActConflict && o.Prefer == "declared":
				set[k] = dv
				newKeys[k] = dh
			case action == ActConflict && o.Prefer == "live":
				newKeys[k] = dh
			}
		}
		if o.Apply {
			if len(set) > 0 {
				if _, err := applyMerge(home, mg, set); err != nil {
					return nil, err
				}
			}
			if len(newKeys) > 0 {
				app := m.Files[p]
				if app.Keys == nil {
					app.Keys = map[string]string{}
				}
				for k, h := range newKeys {
					app.Keys[k] = h
				}
				m.Files[p] = app
			}
		}
	}
	return rows, nil
}

// liveObject parses a live merge-json file of at most limit bytes; a missing one is empty.
func liveObject(home, rel string, limit int64) (map[string]json.RawMessage, error) {
	obj := map[string]json.RawMessage{}
	b, err := readLive(home, rel, limit)
	if errors.Is(err, fs.ErrNotExist) {
		return obj, nil
	}
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return obj, nil
	}
	if err := json.Unmarshal(b, &obj); err != nil {
		return nil, fmt.Errorf("merge %s: the live file is not a JSON object: %w", rel, err)
	}
	return obj, nil
}

func canonHash(v json.RawMessage) string { return Sum(canonical(v, true)) }

// canonical is the compact form of a JSON value (formatting is not significant); absent values are empty.
func canonical(v json.RawMessage, present bool) []byte {
	if !present {
		return nil
	}
	c, err := json.Marshal(v)
	if err != nil {
		return v
	}
	return c
}

// lineDiff lists the lines of a and b that differ, marked "-" (live only) and "+" (declared only), in order.
// It is a diff without context: enough to read a conflict in a config file. Long diffs are cut.
func lineDiff(a, b []byte) string {
	al := strings.Split(strings.TrimRight(string(a), "\n"), "\n")
	bl := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(al)*len(bl) > 4_000_000 {
		return "  (files too large to show a diff)"
	}
	n, m := len(al), len(bl)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if al[i] == bl[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case al[i] == bl[j]:
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			out = append(out, "-"+al[i])
			i++
		default:
			out = append(out, "+"+bl[j])
			j++
		}
	}
	for ; i < n; i++ {
		out = append(out, "-"+al[i])
	}
	for ; j < m; j++ {
		out = append(out, "+"+bl[j])
	}
	if len(out) > 200 {
		out = append(out[:200], fmt.Sprintf("... %d more lines", len(out)-200))
	}
	return strings.Join(out, "\n")
}

func keyset(m map[string]json.RawMessage) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

func entryKeys(m map[string]Entry) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

func sortedPaths(m map[string]bool) []string { return sortedSet(m) }

func sortedSet(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
