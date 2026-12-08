//go:build linux || darwin

package scan

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO given as the root must not block the scan. On main the root was
// checked with os.Stat (not a directory) and then read with os.ReadFile,
// which blocks forever waiting for a writer.
func TestRootFIFODoesNotBlock(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "pipe.go")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := Run(fifo, Options{Now: fixedNow})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("scan of a FIFO root succeeded; want an error")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("scan of a FIFO root blocked for 10s")
	}
}

// A FIFO inside the tree is skipped without blocking.
func TestFIFOInTreeIsSkipped(t *testing.T) {
	root := t.TempDir()
	put(t, root, "a.go", "h := md5.New()\n")
	if err := syscall.Mkfifo(filepath.Join(root, "pipe.go"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan *Result, 1)
	go func() {
		res, err := Run(root, Options{Now: fixedNow})
		if err != nil {
			t.Error(err)
		}
		done <- res
	}()
	select {
	case res := <-done:
		if res != nil && res.Summary.FilesSkipped[SkipIrregular] != 1 {
			t.Errorf("skipped = %v", res.Summary.FilesSkipped)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("scan blocked on a FIFO in the tree")
	}
}
