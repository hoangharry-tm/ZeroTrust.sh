// Package itest holds helpers shared by the -tags integration test suites.
//
// Its one job today is to make a missing dependency fail loudly in a CI job
// that is meant to exercise the integration suite, rather than quietly skip and
// report success on an empty run.
package itest

import "os"

// RequireEnv names the environment variable that, when set to a non-empty
// value, turns every missing-dependency skip into a fatal failure. CI sets it
// in the integration job so the job cannot go green by skipping every test when
// Docker, a browser, or a pinned scanner is absent from the runner.
const RequireEnv = "ZT_REQUIRE_INTEGRATION"

// TB is the slice of *testing.T (and *testing.B) that SkipOrFail needs, so this
// package does not import "testing". *testing.T satisfies it.
type TB interface {
	Helper()
	Skipf(format string, args ...any)
	Fatalf(format string, args ...any)
}

// SkipOrFail bails out of an integration test because a dependency is
// unavailable. Normally it skips (t.Skipf), matching the convention that the
// integration suite is a no-op where its dependencies are absent. When
// RequireEnv is set it fails instead (t.Fatalf), so a runner that is supposed
// to have the dependency cannot hide its absence behind a skip.
//
// Integration tests call it in place of t.Skipf at every point where they bail
// because Docker, a scanner, or a browser is missing.
func SkipOrFail(t TB, format string, args ...any) {
	t.Helper()
	if os.Getenv(RequireEnv) != "" {
		t.Fatalf(format, args...)
		return
	}
	t.Skipf(format, args...)
}
