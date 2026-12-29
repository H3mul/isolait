package relay

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
)

func shows(t *testing.T, b []string, cols, rows int) string {
	t.Helper()
	if len(b) == 0 || len(b) > rows {
		t.Errorf("%d rows on %d", len(b), rows)
	}
	for _, l := range b {
		if ansi.StringWidth(l) > cols {
			t.Errorf("wider than %d: %q", cols, l)
		}
	}
	return ansi.Strip(strings.Join(b, "\n"))
}

// session-resume 2.3
func TestList(t *testing.T) {
	l := &list{head: "isolait resume", names: []string{"session", "folder", "changes"}, chosen: -1}
	for i := range 40 {
		l.rows = append(l.rows, Row{Cells: []string{fmt.Sprintf("api-%04d", i), "~/dev/a/very/long/path/that/goes/on/project", "port 3000"}, Off: i == 1})
	}
	l.rows[2].Cells[1] = "~/evil\x1b[2J\u202e\nname"
	for _, size := range [][2]int{{80, 24}, {40, 10}, {34, 7}, {200, 50}} {
		got := shows(t, l.box(size[0], size[1]), size[0], size[1])
		if !strings.Contains(got, "> api-0000") {
			t.Errorf("%v:\n%s", size, got)
		}
	}
	if b := strings.Join(l.box(200, 50), ""); strings.Contains(b, "\x1b[2J") || strings.Contains(b, "\u202e") {
		t.Error("the name of a folder controls the terminal")
	}
	// full-width-boxes 1.4
	deep := "~/dev/a/folder/that/needs/more/than/32/columns/api"
	wide := &list{names: []string{"session", "folder", "changes"}, rows: []Row{{Cells: []string{"api-1", deep, "port 3000"}}}}
	if !strings.Contains(shows(t, wide.box(200, 24), 200, 24), deep) || strings.Contains(shows(t, wide.box(60, 24), 60, 24), deep) {
		t.Error("a folder is cut although there is room, or takes the room of the other columns")
	}
	if l.box(20, 24) != nil || l.box(80, 5) != nil {
		t.Error("drawn where it does not fit")
	}
	key := func(s string) bool { return l.feed([]byte(s), time.Now()) }
	l.since = time.Now()
	if key("\r") || l.chosen != -1 {
		t.Error("Enter from before chose a session")
	}
	l.since = time.Time{}
	if key("\x1b[B") || key("\r") || l.chosen != -1 {
		t.Error("a session that cannot be started was chosen")
	}
	if key("\x1b[B\x1bOB\x1b[A") || !key("\r") || l.chosen != 2 {
		t.Errorf("chosen %d", l.chosen)
	}
	l.chosen = -1
	if key("0012"); l.filter != "0012" || !strings.Contains(shows(t, l.box(80, 24), 80, 24), "> api-0012") {
		t.Errorf("filter %q", l.filter)
	}
	if !key("\r") || l.chosen != 12 {
		t.Errorf("chosen %d", l.chosen)
	}
	if key("nyé\x7f\x7f\x7f"); l.filter != "0012" {
		t.Errorf("filter %q", l.filter)
	}
	key("zz")
	l.chosen = -1
	if l.box(80, 24); key("\r") || l.chosen != -1 {
		t.Error("nothing matches, and something was chosen")
	}
	if key("\x1b") || l.filter != "" || l.quit {
		t.Error("Escape clears the filter first")
	}
	if !key("\x1b") || !l.quit {
		t.Error("Escape leaves")
	}
	for range 100 {
		key("\x1b[B")
	}
	if got := shows(t, l.box(80, 10), 80, 10); !strings.Contains(got, "> api-0039") {
		t.Errorf("the end of the list:\n%s", got)
	}
}

// session-resume 2.4
func TestNotice(t *testing.T) {
	now := time.Now()
	n := &notice{head: "isolait session overrides", since: now}
	for i := range 30 {
		n.lines = append(n.lines, fmt.Sprintf("+ port %d", 3000+i))
	}
	got := shows(t, n.box(60, 12), 60, 12)
	if !strings.Contains(got, "port 3000") || strings.Contains(got, "port 3029") || !strings.Contains(got, "of 30") {
		t.Errorf("first part:\n%s", got)
	}
	later := now.Add(time.Second)
	if n.feed([]byte("\r"), now) || n.feed([]byte(strings.Repeat("\x1b[B", 50)), later) || n.feed([]byte("\x1b[<0;1;1M"), later) {
		t.Error("closed by a key from before, an arrow or the mouse")
	}
	if got := shows(t, n.box(60, 12), 60, 12); !strings.Contains(got, "port 3029") {
		t.Errorf("the end:\n%s", got)
	}
	if !n.feed([]byte("\r"), later) {
		t.Error("Enter does not close it")
	}
	n = &notice{head: "x", lines: []string{"+ mount " + strings.Repeat("long/", 40) + "end\x1b[2J"}, since: now}
	if got := strings.ReplaceAll(shows(t, n.box(40, 24), 40, 24), "\n", ""); !strings.Contains(got, "end") {
		t.Errorf("cut: %s", got)
	}
}
