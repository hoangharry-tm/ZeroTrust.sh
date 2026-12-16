package score

// IdentityKey is the dedup key the scorer gives a finding whose class and route
// Normalize returned: (class|route) when the route is known, else
// (class|title:<normalised title>). It exports identityKey so that another view
// of a run, such as the terminal UI, groups findings on exactly the scorer's
// key instead of keeping a copy of it.
func IdentityKey(class, route, title string) string { return identityKey(class, route, title) }

// NormTitle is the title as IdentityKey keys a finding that has no route:
// lowercased, trimmed, with runs of whitespace collapsed.
func NormTitle(t string) string { return normTitle(t) }
