package review

import (
	"bytes"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Change is one file that differs from the last reviewed state.
type Change struct {
	Path     string
	Status   string // A added, M changed, D deleted, T another type
	Why      string // why no difference is shown, or ""
	old, new string // object ids; "" when there is none
	Outside  bool   // not in git's view of the project: from the list of files that tools run
	how      string // for what is not a file: what it was and is
}

// Ref is one branch or tag that moved.
type Ref struct {
	Name, What string   // What: new, deleted, added to, rewritten, ...
	Files      []string // "M path", between the two commits
	Remote     bool
}

// Commit is one commit the last reviewed state did not have.
type Commit struct {
	Title string
	Files []string
}

// Report is what a review shows.
type Report struct {
	Known    bool // false: nothing here was ever reviewed
	Since    time.Time
	Sessions int
	Online   bool     // a session since then was started with access to the project's remotes
	Bad      []string // objects whose content does not match their name
	Changes  []Change
	Refs     []Ref
	Commits  []Commit
	More     int // commits left out
	Staged   []string
	Notes    []string // what was not compared
	Diff     string
}

const maxCommits = 200

func (s *Store) report(base, now State, known, diff bool) (*Report, error) {
	r := &Report{Known: known, Since: base.Taken, Sessions: now.Sessions, Online: s.online(), Bad: now.Bad}
	empty, err := s.emptyTree()
	if err != nil {
		return nil, err
	}
	if !known {
		base.Tree, base.Staged = empty, empty
	}
	if r.Changes, err = s.files(base.Tree, now.Tree); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, c := range r.Changes {
		seen[c.Path] = true
	}
	for _, p := range union(base.Guard, now.Guard) {
		a, b := base.Guard[p], now.Guard[p]
		if a == b || seen[p] || (known && a == "" && newlyGuarded(p, base.GuardList, now.GuardList)) {
			continue
		}
		c := Change{Path: p, Status: "M", Outside: true, old: blobOf(a), new: blobOf(b)}
		switch {
		case a == "":
			c.Status = "A"
		case b == "":
			c.Status = "D"
		}
		if (a != "" && c.old == "") || (b != "" && c.new == "") {
			c.Status, c.how = "T", strings.TrimSpace(a+" -> "+b)
		}
		r.Changes = append(r.Changes, c)
	}
	sort.SliceStable(r.Changes, func(i, j int) bool { return r.Changes[i].Path < r.Changes[j].Path })

	for _, n := range now.Nested {
		what := "nested repository, its files were not compared"
		if known && !contains(base.Nested, n) {
			what = "NEW " + what
		}
		r.Notes = append(r.Notes, n+": "+what)
	}
	for _, p := range now.Ignored {
		if p != "" {
			what := ": ignored, not compared"
			if strings.HasSuffix(p, "/") {
				what = ": ignored and not held: what was written there is on the host and was not compared"
			}
			r.Notes = append(r.Notes, p+what)
		}
	}
	r.Notes = append(r.Notes, now.Notes...)
	if now.NoRefs != "" {
		r.Notes = append(r.Notes, now.NoRefs)
	} else if !now.Own {
		r.Notes = append(r.Notes, "git's data lies outside the project, where the agent cannot write: branches were not compared")
	}
	if known && now.Own && base.NoRefs == "" && now.NoRefs == "" {
		if err := s.compareRefs(base, now, r); err != nil {
			return nil, err
		}
		if err := s.staged(base, now, r); err != nil {
			return nil, err
		}
	}
	if err := s.contents(r, diff); err != nil {
		return nil, err
	}
	return r, nil
}

// newlyGuarded reports whether p is recorded only because guard_files names it since the last review.
func newlyGuarded(p string, old, now []string) bool {
	for _, f := range now {
		if !contains(old, f) && under(p, path.Clean(f)) {
			return true
		}
	}
	return false
}

func (s *Store) emptyTree() (string, error) {
	b, err := s.out(strings.NewReader(""), "mktree")
	return strings.TrimSpace(string(b)), err
}

// files compares two trees.
func (s *Store) files(a, b string) ([]Change, error) {
	if a == b {
		return nil, nil
	}
	out, err := s.out(nil, "diff-tree", "-r", "-z", "--raw", "--no-renames", "--no-abbrev", a, b)
	if err != nil {
		return nil, err
	}
	f := split(out)
	var cs []Change
	for i := 0; i+1 < len(f); i += 2 {
		m := strings.Fields(strings.TrimPrefix(f[i], ":"))
		if len(m) != 5 {
			return nil, fmt.Errorf("git diff-tree: unexpected output %q", f[i])
		}
		c := Change{Path: s.rel(f[i+1]), Status: m[4][:1], old: m[2], new: m[3]}
		if m[0] == "000000" {
			c.old = ""
		}
		if m[1] == "000000" {
			c.new = ""
		}
		if c.old == c.new { // only the mode differs
			c.Why = "mode " + m[0] + " -> " + m[1]
		}
		cs = append(cs, c)
	}
	return cs, nil
}

// contents finds out what of the changed files can be shown and, when asked, makes the differences.
func (s *Store) contents(r *Report, diff bool) error {
	var olds, all []string
	for _, c := range r.Changes {
		if c.old != "" {
			olds, all = append(olds, c.old), append(all, c.old)
		}
		if c.new != "" {
			all = append(all, c.new)
		}
	}
	if len(all) == 0 {
		return nil
	}
	have, err := s.have(all)
	if err != nil {
		return err
	}
	bad := map[string]bool{}
	if diff {
		w, err := s.wrong(present(olds, have))
		if err != nil {
			return err
		}
		for _, id := range w {
			bad[id] = true
			r.Bad = append(r.Bad, "object "+id+": its content does not match its name")
		}
	}
	var b strings.Builder
	for i := range r.Changes {
		c := &r.Changes[i]
		_, haveOld := have[c.old]
		_, haveNew := have[c.new]
		switch {
		case c.how != "" || c.Why != "":
		case bad[c.old]:
			c.Why = "old content was replaced"
		case c.new != "" && !haveNew:
			c.Why = "over 1 MB, compared by hash only"
		case c.old != "" && !haveOld:
			c.Why = "old content gone"
		case diff && c.new != "":
			old := c.old
			if old == "" {
				old = s.emptyBlob()
			}
			out, err := s.out(nil, "diff", "--no-ext-diff", "--no-textconv", "--no-color", old, c.new)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, "--- %s (%s)\n", c.Path, c.Status)
			if i := bytes.Index(out, []byte("\n@@ ")); i >= 0 {
				b.Write(out[i+1:])
			} else if len(out) > 0 {
				b.WriteString("binary file\n")
			}
			b.WriteString("\n")
		}
	}
	r.Diff = b.String()
	r.Bad = compact(r.Bad)
	return nil
}

func present(ids []string, have map[string]int64) []string {
	var out []string
	for _, id := range compact(ids) {
		if _, ok := have[id]; ok {
			out = append(out, id)
		}
	}
	return out
}

// compareRefs lists the branches and tags that moved and the commits that are new.
func (s *Store) compareRefs(base, now State, r *Report) error {
	isID := func(v string) bool { return len(v) == len(s.emptyBlob()) && strings.Trim(v, "0123456789abcdef") == "" }
	known := map[string]bool{}
	var ids []string
	for _, m := range []map[string]string{base.Refs, now.Refs} {
		for _, v := range m {
			if isID(v) {
				ids = append(ids, v)
			}
		}
	}
	have := map[string]int64{}
	if len(ids) > 0 {
		var err error
		if have, err = s.have(compact(ids)); err != nil {
			return err
		}
	}
	for _, v := range base.Refs {
		if _, ok := have[v]; ok {
			known[v] = true
		}
	}
	var tips []string
	for _, n := range union(base.Refs, now.Refs) {
		a, b := base.Refs[n], now.Refs[n]
		if a == b {
			continue
		}
		ref := Ref{Name: n, Remote: strings.HasPrefix(n, "refs/remotes/")}
		_, haveA := have[a]
		_, haveB := have[b]
		switch {
		case b == "":
			ref.What = "deleted (was " + a + ")"
		case !isID(b):
			ref.What = fmt.Sprintf("now %q", b)
			if a != "" {
				ref.What = fmt.Sprintf("was %q, now %q", a, b)
			}
		case !haveB:
			ref.What = "names a commit that is not there: " + b
		case a == "":
			ref.What = "new"
			tips = append(tips, b)
		case !haveA:
			ref.What = "rewritten; its old commits are gone"
			tips = append(tips, b)
		default:
			ref.What = "rewritten"
			if _, err := s.out(nil, "merge-base", "--is-ancestor", a, b); err == nil {
				ref.What = "added to"
			}
			out, err := s.out(nil, "diff", "--name-status", "--no-renames", "-z", "--no-ext-diff", a, b)
			if err != nil {
				r.Notes = append(r.Notes, n+": its files could not be compared: "+err.Error())
			}
			ref.Files = pairs(split(out))
			tips = append(tips, b)
		}
		r.Refs = append(r.Refs, ref)
	}
	if len(tips) == 0 {
		return nil
	}
	var in strings.Builder
	for _, t := range compact(tips) {
		in.WriteString(t + "\n")
	}
	for k := range known {
		in.WriteString("^" + k + "\n")
	}
	// -c: for a merge, the files that differ from both sides
	out, err := s.out(strings.NewReader(in.String()), "log", "--stdin", "-z", "-c", "--no-renames", "--name-status", "--no-ext-diff", "--no-show-signature", "--format=%x01%h %s")
	if err != nil {
		r.Notes = append(r.Notes, "new commits could not be listed: "+err.Error())
		return nil
	}
	r.Commits = commits(out)
	if n := len(r.Commits); n > maxCommits {
		r.Commits, r.More = r.Commits[:maxCommits], n-maxCommits
	}
	return nil
}

func commits(out []byte) []Commit {
	var cs []Commit
	for _, e := range strings.Split(string(out), "\x01") {
		f := strings.Split(e, "\x00")
		if f[0] == "" {
			continue
		}
		var rest []string
		for _, x := range f[1:] {
			if x = strings.TrimPrefix(x, "\n"); x != "" {
				rest = append(rest, x)
			}
		}
		cs = append(cs, Commit{Title: strings.TrimSpace(f[0]), Files: pairs(rest)})
	}
	return cs
}

func pairs(f []string) []string {
	var out []string
	for i := 0; i+1 < len(f); i += 2 {
		out = append(out, f[i]+" "+f[i+1])
	}
	return out
}

// staged lists files whose staged content is neither what was staged at the last review nor what the file holds: a
// commit would take it in although the file looks different.
func (s *Store) staged(base, now State, r *Report) error {
	if now.Staged == "" || base.Staged == "" || now.Staged == base.Staged {
		return nil
	}
	moved, err := s.files(base.Staged, now.Staged)
	if err != nil {
		return err
	}
	differ, err := s.files(now.Staged, now.Tree)
	if err != nil {
		return err
	}
	d := map[string]bool{}
	for _, c := range differ {
		d[c.Path] = true
	}
	for _, c := range moved {
		if d[c.Path] && c.Path != "" && c.new != "" {
			r.Staged = append(r.Staged, c.Path)
		}
	}
	return nil
}

// Clean reports whether there is nothing to review.
func (r *Report) Clean() bool {
	return r.Known && len(r.Bad)+len(r.Changes)+len(r.Refs)+len(r.Staged) == 0
}

// String is the review as the user reads it, safe to print to a terminal.
func (r *Report) String() string {
	var b strings.Builder
	line := func(f string, a ...any) { fmt.Fprintf(&b, "%s\n", Printable(fmt.Sprintf(f, a...))) }
	for _, x := range r.Bad {
		line("WARNING: git's own data was tampered with: %s", x)
	}
	if !r.Known {
		line("nothing in this project was ever reviewed: there is no record from before the first session, so everything is listed")
	} else {
		line("since the last review (%s): %d changed files, %d sessions", r.Since.Local().Format("2006-01-02 15:04"), len(r.Changes), r.Sessions)
	}
	for _, c := range r.Changes {
		why := c.Why
		if c.how != "" {
			why = c.how
		}
		if c.Outside {
			why = strings.TrimPrefix(why+"; run or obeyed by your tools", "; ")
		}
		if why != "" {
			why = "  (" + why + ")"
		}
		line("  %s %s%s", c.Status, c.Path, why)
	}
	for _, p := range r.Staged {
		line("  staged content differs from the file, and a commit would take it: %s", p)
	}
	if len(r.Refs) > 0 {
		line("branches and tags")
	}
	for _, f := range r.Refs {
		line("  %s: %s", f.Name, f.What)
		if f.Remote {
			if r.Online {
				line("    compare it with the remote (git ls-remote): the agent can move it too")
			} else {
				line("    WARNING: no session since the last review was started with access to that remote")
			}
		}
		for _, x := range f.Files {
			line("    %s", x)
		}
	}
	if len(r.Commits) > 0 {
		line("new commits")
	}
	for _, c := range r.Commits {
		line("  %s", c.Title)
		for _, x := range c.Files {
			line("    %s", x)
		}
	}
	if r.More > 0 {
		line("  and %d more", r.More)
	}
	if len(r.Notes) > 0 {
		line("not compared")
	}
	for _, n := range r.Notes {
		line("  %s", n)
	}
	if r.Diff != "" {
		b.WriteString("\n")
		for _, l := range strings.SplitAfter(r.Diff, "\n") {
			b.WriteString(Printable(strings.TrimSuffix(l, "\n")))
			if strings.HasSuffix(l, "\n") {
				b.WriteString("\n")
			}
		}
	}
	return b.String()
}

// Printable shows control characters, invisible characters and ones that change the reading direction as <U+XXXX>: what
// the agent wrote must neither drive the terminal nor look different from what it is.
func Printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\t' || r == ' ' || unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "<U+%04X>", r)
		}
	}
	return b.String()
}

func blobOf(g string) string {
	mode, id, _ := strings.Cut(g, " ")
	if strings.HasPrefix(mode, "100") {
		return id
	}
	return ""
}

func union(a, b map[string]string) []string {
	var out []string
	for k := range a {
		out = append(out, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func contains(l []string, x string) bool {
	for _, y := range l {
		if x == y {
			return true
		}
	}
	return false
}
