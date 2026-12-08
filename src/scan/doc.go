// Package scan is the crypto inventory scanner and classifier (pipeline stages
// 1 and 2, Discovery and Correlation). It walks a directory tree, parses X.509
// certificates and keys, applies the pattern rules in rules/ to source and
// config files, classifies every finding, and reports the result as text, JSON
// or a CycloneDX 1.6 cryptographic bill of materials (CBOM).
//
// It is pattern matching, not data-flow analysis. See docs/scan-output.md for
// the output contract and the known limits.
package scan
