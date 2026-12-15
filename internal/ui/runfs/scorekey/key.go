// Package scorekey is the benchmark scorer's identity of a confirmed
// finding, which every view groups candidates on so that a group's count
// of distinct findings is the scorer's. normalize.go and model.go are
// verbatim copies from bench/score at commit f9f39a4 (branch v2); this
// file only exports what the views need of them. The package is replaced
// by a direct import of bench/score when ui/final merges into v2.
package scorekey

// IdentityKey exports identityKey: the scorer's dedup key of a finding
// whose class and route Normalize gave.
func IdentityKey(class, route, title string) string { return identityKey(class, route, title) }

// NormTitle exports normTitle: the title as IdentityKey keys a finding
// with no route on it, lowercased with its whitespace collapsed.
func NormTitle(t string) string { return normTitle(t) }
