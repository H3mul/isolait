// Package procname changes the command line under which this process is listed.
package procname

import (
	"os"
	"strings"
	"sync"
	"unsafe"
)

var (
	mu    sync.Mutex
	area  []byte // the memory of the arguments, as the kernel shows it
	saved []byte
)

// Keep gives os.Args memory of its own, so that Set can write over the old one. It is the first thing that main does: what
// was made from the arguments before would change with them.
func Keep() {
	mu.Lock()
	defer mu.Unlock()
	if len(os.Args) == 0 || os.Args[0] == "" || area != nil {
		return
	}
	start, n := unsafe.StringData(os.Args[0]), 0
	for _, a := range os.Args {
		if a != "" && unsafe.StringData(a) != (*byte)(unsafe.Add(unsafe.Pointer(start), n)) {
			return // not in one piece: leave it alone
		}
		n += len(a) + 1
	}
	area = unsafe.Slice(start, n)
	saved = append([]byte(nil), area...)
	for i, a := range os.Args {
		os.Args[i] = strings.Clone(a)
	}
}

// Set makes name the whole command line, cut to the room that there is. An empty one brings the own one back.
func Set(name string) {
	mu.Lock()
	defer mu.Unlock()
	if len(area) < 3 {
		return
	}
	if name == "" {
		copy(area, saved)
		return
	}
	clear(area[copy(area[:len(area)-2], name):])
	area[len(area)-1] = 1 // no zero at the end: the kernel then shows only what is before the first one (setproctitle)
}
