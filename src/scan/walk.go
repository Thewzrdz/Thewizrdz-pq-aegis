package scan

import (
	"fmt"
	"io/fs"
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
}

type walker struct {
	maxSize  int64
	files    []walkEntry
	skipped  map[string]int
	warnings []string
}

// walk lists the regular files under root in lexical order. It never follows
// a symbolic link and never enters .git, node_modules or vendor. If root is a
// file, that single file is returned.
func walk(root string, maxSize int64) (*walker, error) {
	st, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	w := &walker{maxSize: maxSize, skipped: map[string]int{}}
	if !st.IsDir() {
		w.add(filepath.Base(root), root, st.Size())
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
			w.add(w.rel(root, p), p, info.Size())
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

func (w *walker) add(rel, abs string, size int64) {
	if size > w.maxSize {
		w.skipped[SkipTooLarge]++
		return
	}
	w.files = append(w.files, walkEntry{rel: rel, abs: abs, size: size})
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
