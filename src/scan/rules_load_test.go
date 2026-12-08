package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A --rules file is user input: an oversized one or one with trailing data
// must be refused with an error that names it, not loaded in part.
func TestLoadRulesRefusesHostileFiles(t *testing.T) {
	rule := `{"schema_version":"1","rules":[{"id":"x-md5","kind":"code","files":["*.go"],"pattern":"md5x","algorithm":"MD5"}]}`
	for name, body := range map[string]string{
		"huge.json":     rule + strings.Repeat(" ", 2<<20),
		"trailing.json": rule + `{"schema_version":"1","rules":[]}`,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRules(dir); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: err %v, want an error naming the file", name, err)
		}
	}
	for name, body := range map[string]string{
		"badre.json": `{"schema_version":"1","rules":[{"id":"y","kind":"code","files":["*.go"],"pattern":"(","algorithm":"MD5"}]}`,
		"dup.json":   `{"schema_version":"1","rules":[{"id":"go-md5","kind":"code","files":["*.go"],"pattern":"x","algorithm":"MD5"}]}`,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRules(dir); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}
