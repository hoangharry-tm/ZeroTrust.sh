package oracle

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// execServiceCall records one ExecService invocation for assertions.
type execServiceCall struct {
	service string
	req     core.ExecRequest
}

// fakeHarness is a hermetic in-memory implementation of core.Harness built from
// the core interfaces alone (no internal/sandbox import). Behaviour is injected
// through the function fields; everything is recorded for assertions.
type fakeHarness struct {
	baseURL     string
	send        func(ctx context.Context, req core.HTTPRequest) (core.HTTPResponse, error)
	exec        func(ctx context.Context, req core.ExecRequest) (core.ExecResult, error)
	execService func(ctx context.Context, service string, req core.ExecRequest) (core.ExecResult, error)

	mu           sync.Mutex
	proxy        []core.ProxyLogEntry
	seq          int
	resets       int
	serviceCalls []execServiceCall
}

var _ core.Harness = (*fakeHarness)(nil)

func (f *fakeHarness) Boot(context.Context) error     { return nil }
func (f *fakeHarness) Teardown(context.Context) error { return nil }
func (f *fakeHarness) BaseURL() string                { return f.baseURL }

func (f *fakeHarness) Send(ctx context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
	var (
		resp core.HTTPResponse
		err  error
	)
	if f.send != nil {
		resp, err = f.send(ctx, req)
	} else {
		resp = core.HTTPResponse{Status: 200}
	}
	f.mu.Lock()
	f.seq++
	entry := core.ProxyLogEntry{
		ID:      fmt.Sprintf("px-%d", f.seq),
		Time:    time.Now().UTC(),
		Src:     "attacker",
		Dst:     "target",
		Request: req,
	}
	if err == nil {
		r := resp
		entry.Response = &r
	}
	f.proxy = append(f.proxy, entry)
	f.mu.Unlock()
	return resp, err
}

func (f *fakeHarness) Exec(ctx context.Context, req core.ExecRequest) (core.ExecResult, error) {
	if f.exec != nil {
		return f.exec(ctx, req)
	}
	return core.ExecResult{}, nil
}

func (f *fakeHarness) Reset(context.Context) error {
	f.mu.Lock()
	f.resets++
	f.mu.Unlock()
	return nil
}

func (f *fakeHarness) ProxyLog(context.Context) ([]core.ProxyLogEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]core.ProxyLogEntry, len(f.proxy))
	copy(out, f.proxy)
	return out, nil
}

func (f *fakeHarness) ExecService(ctx context.Context, service string, req core.ExecRequest) (core.ExecResult, error) {
	f.mu.Lock()
	f.serviceCalls = append(f.serviceCalls, execServiceCall{service: service, req: req})
	f.mu.Unlock()
	if f.execService != nil {
		return f.execService(ctx, service, req)
	}
	return core.ExecResult{ExitCode: 0}, nil
}

// logEntry appends a proxy-log entry the PoC did not send itself (e.g. a
// target-originated callback the proxy observed) and returns its ID.
func (f *fakeHarness) logEntry(src string, req core.HTTPRequest) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	id := fmt.Sprintf("px-%d", f.seq)
	f.proxy = append(f.proxy, core.ProxyLogEntry{ID: id, Time: time.Now().UTC(), Src: src, Dst: "oob", Request: req})
	return id
}

func (f *fakeHarness) resetCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.resets
}

func (f *fakeHarness) serviceCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.serviceCalls)
}
