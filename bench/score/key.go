package score

// IdentityKey is the exported form of the scorer's dedup identity: the
// normalized class plus the canonical route, or, when the route is unknown, the
// class plus the whitespace-normalized title. External tools use it to key
// findings exactly as the scorer does.
func IdentityKey(class, route, title string) string {
	return identityKey(class, route, title)
}

// NormTitle lowercases a finding title and collapses runs of whitespace, as the
// scorer does before using the title as an identity fallback.
func NormTitle(t string) string {
	return normTitle(t)
}
