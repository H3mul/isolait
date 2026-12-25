package profile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// errNotComparable is what readLive returns for a live path it does not read.
var errNotComparable = errors.New("not a readable regular file within the size limit")

// readLive reads home/rel on behalf of a host command. The live home belongs to the agent, so nothing it puts there
// may make the command hang, read without limit or leave the home: the file is opened below home without following
// links or waiting for a FIFO's writer, and its type and size are judged on the open file. A missing file is
// fs.ErrNotExist; anything that is not a readable regular file of at most limit bytes is errNotComparable.
func readLive(home, rel string, limit int64) ([]byte, error) {
	if err := CheckNoLinks(home, rel); err != nil {
		return nil, err
	}
	refuse := func(err error) ([]byte, error) {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return nil, fmt.Errorf("%s: %w", filepath.Join(home, rel), errNotComparable)
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return refuse(err)
	}
	defer root.Close()
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return refuse(err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return refuse(err)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return refuse(err)
	}
	return b, nil
}

// replaceable reports whether --prefer declared may replace what is at home/rel: a file of any kind, never a directory.
func replaceable(home, rel string, o Options) bool {
	fi, err := os.Lstat(filepath.Join(home, rel))
	return o.Apply && o.Prefer == "declared" && err == nil && !fi.IsDir()
}

// under reports whether rel is one of paths or lies below one.
func under(rel string, paths []string) bool {
	for _, p := range paths {
		if rel == p || strings.HasPrefix(rel, p+"/") {
			return true
		}
	}
	return false
}
