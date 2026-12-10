//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package scan

import (
	"os"
	"syscall"
)

// openNoFollow opens a file for reading without following a final symbolic
// link and without blocking if the path has become a FIFO.
func openNoFollow(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- name is a file the walk found under the path the user asked to scan
}
