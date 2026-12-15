package sanitize

// steps runs f on in and returns the bytes the scan examined meanwhile
// (examinedHook). Tests that use it must not run in parallel.
func steps(f func(string), in string) int {
	var total int
	examinedHook = func(n int) { total += n }
	defer func() { examinedHook = nil }()
	f(in)
	return total
}
