package scan

import (
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A root that is itself a symbolic link must not be followed. On main the
// walk followed it with os.Stat and then silently scanned nothing, which
// reads as a clean result.
func TestRootSymlinkIsRejected(t *testing.T) {
	target := t.TempDir()
	put(t, target, "a.go", "h := md5.New()\n")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create symlinks here: %v", err)
		}
		t.Fatal(err)
	}
	res, err := Run(link, Options{Now: fixedNow})
	if err == nil {
		t.Fatalf("scan of a symlinked root succeeded with %d files scanned; want an error", res.Summary.FilesScanned)
	}
	if !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("error %q does not say why", err)
	}
	fileLink := filepath.Join(t.TempDir(), "file.go")
	if err := os.Symlink(filepath.Join(target, "a.go"), fileLink); err != nil {
		t.Fatal(err)
	}
	if res, err := Run(fileLink, Options{Now: fixedNow}); err == nil {
		t.Errorf("scan of a symlinked file root succeeded with %d findings; want an error", len(res.Findings))
	}
}

// A Windows junction used as the root is reported, not silently scanned as
// an empty tree.
func TestRootJunctionIsRejected(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("junctions are a Windows feature")
	}
	target := t.TempDir()
	put(t, target, "a.go", "h := md5.New()\n")
	j := filepath.Join(t.TempDir(), "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", j, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J failed: %v %s", err, out)
	}
	res, err := Run(j, Options{Now: fixedNow})
	if err == nil {
		t.Fatalf("scan of a junction root succeeded with %d files scanned; want an error", res.Summary.FilesScanned)
	}
}

// A junction inside the tree is never entered.
func TestJunctionInTreeIsNotFollowed(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("junctions are a Windows feature")
	}
	outside := t.TempDir()
	put(t, outside, "secret.go", "h := md5.New()\n")
	root := t.TempDir()
	put(t, root, "ok.go", "sha1.New()\n")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(root, "j"), outside).CombinedOutput(); err != nil {
		t.Skipf("mklink /J failed: %v %s", err, out)
	}
	res, err := Run(root, Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Path != "ok.go" {
			t.Errorf("finding outside the tree: %+v", f)
		}
	}
}

// The size cap is enforced while reading: a file that grows after the walk
// is not read past the cap.
func TestReadEntryCapsGrowthAfterWalk(t *testing.T) {
	root := t.TempDir()
	put(t, root, "a.go", "h := md5.New()\n")
	w, err := walk(root, 100)
	if err != nil || len(w.files) != 1 {
		t.Fatalf("walk: %v %+v", err, w)
	}
	f, err := os.OpenFile(filepath.Join(root, "a.go"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(strings.Repeat("x", 1000)); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := readEntry(w.files[0], 100); !errors.Is(err, errTooLarge) {
		t.Errorf("readEntry after growth: %v, want errTooLarge", err)
	}
	if data, err := readEntry(w.files[0], 2000); err != nil || len(data) != 1015 {
		t.Errorf("readEntry with room: %d bytes, %v", len(data), err)
	}
}

// A file replaced between the walk and the read is not read.
func TestReadEntryRejectsSwappedFile(t *testing.T) {
	root := t.TempDir()
	put(t, root, "a.go", "h := md5.New()\n")
	put(t, root, "b.go", "sha1.New()\n")
	w, err := walk(root, 100)
	if err != nil || len(w.files) != 2 {
		t.Fatalf("walk: %v %+v", err, w)
	}
	if err := os.Remove(filepath.Join(root, "a.go")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "b.go"), filepath.Join(root, "a.go")); err != nil {
		t.Fatal(err)
	}
	if _, err := readEntry(w.files[0], 100); !errors.Is(err, errChanged) {
		t.Errorf("readEntry of a swapped file: %v, want errChanged", err)
	}
}

// The largest possible cap still reads files. maxSize+1 overflowed to a
// negative limit, so every file read as empty and the scan found nothing.
func TestReadEntryWithMaximumCap(t *testing.T) {
	root := t.TempDir()
	put(t, root, "a.go", "h := md5.New()\n")
	res, err := Run(root, Options{MaxFileSize: math.MaxInt64, Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Errorf("findings %+v, want the MD5 one", res.Findings)
	}
}
