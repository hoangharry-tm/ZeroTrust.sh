package itest

import "testing"

// recorder is a fake TB that records which bail-out method SkipOrFail called,
// without actually skipping or failing the real test.
type recorder struct {
	skipped bool
	failed  bool
	msg     string
}

func (r *recorder) Helper() {}
func (r *recorder) Skipf(format string, _ ...any) {
	r.skipped = true
	r.msg = format
}
func (r *recorder) Fatalf(format string, _ ...any) {
	r.failed = true
	r.msg = format
}

func TestSkipOrFailSkipsByDefault(t *testing.T) {
	t.Setenv(RequireEnv, "")
	r := &recorder{}
	SkipOrFail(r, "docker unreachable: %v", "boom")
	if !r.skipped || r.failed {
		t.Fatalf("with %s unset: skipped=%v failed=%v, want skipped", RequireEnv, r.skipped, r.failed)
	}
}

func TestSkipOrFailFailsWhenRequired(t *testing.T) {
	t.Setenv(RequireEnv, "1")
	r := &recorder{}
	SkipOrFail(r, "docker unreachable: %v", "boom")
	if !r.failed || r.skipped {
		t.Fatalf("with %s=1: skipped=%v failed=%v, want failed", RequireEnv, r.skipped, r.failed)
	}
}
