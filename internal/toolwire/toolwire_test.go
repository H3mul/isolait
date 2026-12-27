package toolwire

import (
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestFloodDoesNotStopTheServer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	var now, most atomic.Int32
	release := make(chan struct{})
	go Serve(l, func(*net.UnixConn, Request, []*os.File) Result {
		n := now.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		<-release
		now.Add(-1)
		return Result{Code: 3}
	})
	const n = maxConns + 40
	files := []*os.File{os.Stdin, os.Stdout, os.Stderr}
	results := make(chan Result, n)
	for range n {
		go func() {
			r, err := Run(path, Request{Tool: "x"}, files, nil, nil)
			if err != nil {
				t.Error(err)
			}
			results <- r
		}()
	}
	time.Sleep(300 * time.Millisecond)
	if m := most.Load(); m != maxConns {
		t.Errorf("%d commands at once, want %d", m, maxConns)
	}
	close(release)
	for range n {
		select {
		case r := <-results:
			if r.Code != 3 {
				t.Errorf("%+v", r)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a command got no answer")
		}
	}
}
