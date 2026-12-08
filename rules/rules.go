// Package rules embeds the data files in this directory so the aegis binary
// carries the default rule set. The files are plain JSON and can be edited
// without knowing Go; see README.md for the format.
package rules

import "embed"

// FS holds every *.json file in this directory.
//
//go:embed *.json
var FS embed.FS
