package scan

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Skip reasons recorded in Summary.FilesSkipped.
const (
	SkipSymlink    = "symlink"
	SkipIrregular  = "not-regular-file"
	SkipTooLarge   = "too-large"
	SkipBinary     = "binary"
	SkipSkippedDir = "skipped-directory"
)

// defaultSkipDirs are directory names never entered.
var defaultSkipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true}

// derExt are extensions whose files are tried as DER even if they look binary.
var derExt = map[string]bool{".der": true, ".cer": true, ".crt": true, ".key": true, ".p8": true, ".pk8": true, ".pub": true, ".csr": true}

// walkEntry is a regular file found by the walker.
type walkEntry struct {
	rel  string // slash-separated, relative to the root
	abs  string
	size int64
	info fs.FileInfo // from Lstat during the walk; compared with the opened file
}

type walker struct {
	maxSize  int64
	files    []walkEntry
	skipped  map[string]int
	warnings []string
}

// walk lists the regular files under root in lexical order. It never follows
// a symbolic link (or a Windows junction, which Lstat reports as irregular)
// and never enters .git, node_modules or vendor. If root is a regular file,
// that single file is returned. A root that is itself a link or not a regular
// file or directory is an error: following it would break the "never follows
// links" promise, and reading a FIFO or device could block forever.
func walk(root string, maxSize int64) (*walker, error) {
	st, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	switch {
	case st.Mode()&fs.ModeSymlink != 0:
		return nil, fmt.Errorf("%s is a symbolic link; scan does not follow links, pass the target path instead", root)
	case !st.IsDir() && !st.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file or directory (mode %s)", root, st.Mode().Type())
	}
	w := &walker{maxSize: maxSize, skipped: map[string]int{}}
	if !st.IsDir() {
		w.add(filepath.Base(root), root, st)
		return w, nil
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			w.warnings = append(w.warnings, fmt.Sprintf("%s: %s", w.rel(root, p), oneLine(err.Error())))
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if p == root {
			return nil
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			w.skipped[SkipSymlink]++
		case d.IsDir():
			if defaultSkipDirs[d.Name()] {
				w.skipped[SkipSkippedDir]++
				return fs.SkipDir
			}
		case !d.Type().IsRegular():
			w.skipped[SkipIrregular]++
		default:
			info, err := d.Info()
			if err != nil {
				w.warnings = append(w.warnings, fmt.Sprintf("%s: %s", w.rel(root, p), oneLine(err.Error())))
				return nil
			}
			w.add(w.rel(root, p), p, info)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(w.files, func(i, j int) bool { return w.files[i].rel < w.files[j].rel })
	return w, nil
}

func (w *walker) rel(root, p string) string {
	r, err := filepath.Rel(root, p)
	if err != nil {
		return filepath.ToSlash(p)
	}
	return filepath.ToSlash(r)
}

func (w *walker) add(rel, abs string, info fs.FileInfo) {
	if info.Size() > w.maxSize {
		w.skipped[SkipTooLarge]++
		return
	}
	w.files = append(w.files, walkEntry{rel: rel, abs: abs, size: info.Size(), info: info})
}

// errChanged reports a file that was replaced between the walk and the read.
var errChanged = errors.New("file changed during the scan (replaced by another file, link or special file); not read")

// errTooLarge reports a file that grew past the size cap after the walk.
var errTooLarge = errors.New("file grew past the size cap during the scan")

// readEntry reads a file found by the walk. The size cap is enforced while
// reading (never more than maxSize+1 bytes are read), so a file that grows
// after the walk cannot make the scanner read more than the cap. The opened
// file must be the same regular file the walk saw; a file swapped for a link,
// FIFO or device in between is not read. On Unix the open itself uses
// O_NOFOLLOW and O_NONBLOCK so it neither follows a swapped-in link nor
// blocks on a swapped-in FIFO.
func readEntry(e walkEntry, maxSize int64) ([]byte, error) {
	f, err := openNoFollow(e.abs)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || (e.info != nil && !os.SameFile(e.info, st)) {
		return nil, errChanged
	}
	// Read one byte past the cap to tell "exactly maxSize" from "larger".
	// maxSize+1 would overflow for math.MaxInt64 and read nothing.
	limit := maxSize
	if limit < math.MaxInt64 {
		limit++
	}
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSize {
		return nil, errTooLarge
	}
	return data, nil
}

// looksBinary reports whether the data has a NUL byte in its first 8000 bytes.
func looksBinary(data []byte) bool {
	n := len(data)
	if n > 8000 {
		n = 8000
	}
	for _, b := range data[:n] {
		if b == 0 {
			return true
		}
	}
	return false
}

func hasDERExt(rel string) bool {
	return derExt[strings.ToLower(filepath.Ext(rel))]
}
