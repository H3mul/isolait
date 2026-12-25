package review

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An edit in the same second as the scan, of the same size and with the old modification time put back, looks unchanged
// to git, which compares whole seconds.
func TestAnEditInTheSecondOfTheScanIsSeen(t *testing.T) {
	old := time.Now().Add(-48 * time.Hour)
	for i := 0; i < 5; i++ { // the scan and the edit have to share a second
		p := repo(t)
		f := filepath.Join(p.dir, "a.txt")
		time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(1050 * time.Millisecond))) // file times lag a few ms
		start := time.Now().Unix()
		p.write("a.txt", "one\n")
		os.Chtimes(f, old, old)
		p.begin()
		g, err := os.OpenFile(f, os.O_WRONLY, 0) // the same inode
		if err != nil {
			t.Fatal(err)
		}
		g.WriteString("two\n")
		g.Close()
		os.Chtimes(f, old, old)
		same := time.Now().Unix() == start
		r := p.review()
		has(t, r, "-one", "+two")
		if same {
			return
		}
	}
	t.Skip("this machine is too slow to scan and edit within one second")
}
