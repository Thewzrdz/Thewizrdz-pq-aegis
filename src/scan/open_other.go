//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package scan

import "os"

// openNoFollow opens a file for reading. On these platforms there is no
// portable O_NOFOLLOW; readEntry instead checks that the opened file is the
// regular file the walk saw (os.SameFile), which catches a swapped-in link.
func openNoFollow(name string) (*os.File, error) {
	return os.Open(name) // #nosec G304 -- name is a file the walk found under the path the user asked to scan
}
