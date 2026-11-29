package profile

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// CheckNoLinks refuses rel (a clean path below root) when a component of it that exists is a symbolic link. The
// agent can plant symlinks in its live home, and the host side (push, pull, reset) must never follow one: a link to
// a host file would make a push overwrite it, a pull copy it, and a reset move it.
func CheckNoLinks(root, rel string) error {
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil // the rest of the path does not exist either
			}
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link; refusing to follow it", cur)
		}
	}
	return nil
}
