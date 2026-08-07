// Copyright 2026 Minh Hoang Ton
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package joern wraps the Joern CPG engine HTTP API (Apache 2.0).
//
// # Architecture
//
// Joern is pre-started at CLI launch (before file ingestion) to eliminate JVM
// cold-start latency. It builds the Universal Code Property Graph (AST + CFG +
// PDG + call graph) for all in-scope source files and serves inter-procedural
// taint queries via an HTTP JSON API on 127.0.0.1 only.
//
// The CPG is shared between both detection paths via the pkg/Graph interface:
//   - Deterministic's Joern taint analysis calls TaintPaths directly.
//   - Reasoning's Heuristic Targeting and Call Chain Assembler call QueryNodes,
//     GetCallGraph, GetCallers, GetCallees, and GetNeighboursAtDepth.
//
// # Subprocess lifecycle
//
// A Client can operate in two modes:
//
//  1. Externally managed — created with New() and pointed at a pre-running
//     Joern server (CI, Docker, local dev). No subprocess is spawned; Start
//     and Stop are no-ops. Use WithServerURL to set the base URL.
//
//  2. Self-managed — created with New(WithBinaryPath("joern-server"), ...).
//     Call Start(ctx) to spawn the subprocess; it will be killed on Stop.
//     Start validates port availability, binds the server to 127.0.0.1,
//     and polls /ready until the JVM is warm. Stop sends SIGTERM → waits →
//     SIGKILL to prevent subprocess leaks.
//
// # Security contract
//
//   - The HTTP server ALWAYS binds to 127.0.0.1 (loopback only), never 0.0.0.0.
//   - New() rejects any serverURL whose host is not localhost / 127.0.0.1 / ::1.
//   - Start() refuses to bind a port already in use (ErrPortInUse), preventing
//     silent attachment to an unknown existing process.
//   - The managed subprocess is always cleaned up: Stop escalates SIGTERM →
//     SIGKILL if the process does not exit within the configured timeout.
//
// # Incremental CPG patching
//
// On repeat scans the CPG is loaded from a serialized snapshot and patched with
// a depth-5 BFS update rooted at each changed function (IncrementalPatch).
// Depth 5 is the taint-correctness bound from Li et al. (ICSE 2024) and
// Effendi et al. (SOAP/PLDI 2025, Joern core team). If any changed function has
// ≥ 50 callers (hub module), ErrHubModuleDetected is returned and the caller
// must fall back to BuildCPG for a full rebuild.
package cpg_engine

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hoangharry-tm/zerotrust/internal/shared/config"

	"github.com/hoangharry-tm/zerotrust/pkg/postgres"
)

// defaults for all configurable timeouts and retry counts.
const (
	defaultServerURL    = "http://127.0.0.1:8080"
	defaultBinaryPath   = "joern" // Homebrew installs as "joern", not "joern-server"
	defaultHost         = "127.0.0.1"
	defaultPingInterval = config.JoernPingInterval
	defaultPingTimeout  = config.JoernPingTimeout
	defaultStopTimeout  = config.JoernStopTimeout
	defaultQueryTimeout = config.JoernQueryTimeout
	defaultBuildTimeout = config.JoernBuildTimeout
)

// Option configures a Client.
type Option func(*Client)

// WithServerURL sets the base URL of the Joern HTTP server.
// The host must be localhost, 127.0.0.1, or ::1; any other host causes New
// to return ErrInvalidServerURL.
func WithServerURL(u string) Option { return func(c *Client) { c.serverURL = u } }

// WithBinaryPath sets the path to the joern-server binary used by Start.
// Defaults to "joern-server" (resolved via PATH).
func WithBinaryPath(path string) Option { return func(c *Client) { c.binaryPath = path } }

// WithHost sets the interface that joern-server binds to.
// Must be a loopback address; defaults to 127.0.0.1.
func WithHost(host string) Option { return func(c *Client) { c.host = host } }

// WithPort sets the TCP port for the subprocess. Defaults to 8080.
func WithPort(port int) Option { return func(c *Client) { c.port = port } }

// WithQueryTimeout sets the per-query HTTP timeout. Defaults to 30 s.
func WithQueryTimeout(d time.Duration) Option { return func(c *Client) { c.queryTimeout = d } }

// WithBuildTimeout sets the maximum duration for a full CPG build. Defaults to 120 s.
func WithBuildTimeout(d time.Duration) Option { return func(c *Client) { c.buildTimeout = d } }

// WithPingRetries sets how many times Ping retries before returning
// ErrJoernUnreachable. Each attempt waits 500 ms. Defaults to 12 (total 6 s).
// Note: on cold start, the first successful attempt may block ~30 s internally
// (Joern REPL initialization) before returning — this counts as one retry.
func WithPingRetries(n int) Option { return func(c *Client) { c.pingRetries = n } }

// WithSubprocessStderr routes the Joern JVM's stderr to w (default: io.Discard).
// All CPG data arrives via the HTTP API; the JVM's own output is startup
// classpath noise. Pass os.Stderr here when debugging Joern startup failures.
func WithSubprocessStderr(w io.Writer) Option { return func(c *Client) { c.subprocessStderr = w } }

// WithMaxHeapMB sets the managed Joern subprocess's JVM -Xmx in megabytes.
// 0 (the zero value) leaves the JVM's ergonomic default (1/4 of system RAM)
// in place — pass config.C.JoernMaxHeapMB explicitly to get the tool's
// configured default instead of the bare JVM one.
func WithMaxHeapMB(mb int) Option { return func(c *Client) { c.maxHeapMB = mb } }

// SetDBBackend attaches a DB read backend to the Client. When set,
// all graph read queries (QueryNodes, GetCallers, GetCallees, etc.) read from
// DB instead of hitting Joern HTTP — only TaintPaths still uses Joern HTTP.
// Call after IngestCPGToDB completes to enable the fast path.
// Safe to call at any point in the Client lifecycle; subsequent Graph() calls
// inherit the backend.
func (c *Client) SetDBBackend(db *postgres.DB, projectID, cpgVersion string) {
	c.pgDB = db
	c.pgProjectID = projectID
	c.pgCPGVersion = cpgVersion
}

// Client wraps the Joern HTTP server API and optionally manages its subprocess.
// All exported methods are safe to call concurrently.
type Client struct {
	serverURL        string
	binaryPath       string
	host             string
	port             int
	pingRetries      int
	queryTimeout     time.Duration
	buildTimeout     time.Duration
	maxHeapMB        int       // JVM -Xmx passed via joern's -J passthrough; 0 = JVM ergonomic default
	subprocessStderr io.Writer // JVM stderr sink; defaults to io.Discard

	httpClient *http.Client

	// Optional DB backend for graph reads. Set via SetDBBackend.
	pgDB         *postgres.DB
	pgProjectID  string
	pgCPGVersion string

	// pre-flagged sinks — populated by PreFlagSinks before CPG build.
	preFlaggedMu    sync.Mutex
	preFlaggedSinks []TaintSink

	// joernVersion is the semantic version string detected at startup.
	// Used to invalidate old CPG snapshots on version change.
	joernVersion string

	// subprocess state — protected by mu.
	// cmd is non-nil only when this client spawned the process via Start.
	mu       sync.Mutex
	cmd      *exec.Cmd
	done     chan struct{} // closed when the subprocess exits
	crashed  atomic.Bool   // set by the crash-watcher goroutine
	stopping atomic.Bool   // set by Stop before signalling, so the crash
	// watcher can tell an intentional shutdown from a real crash.
}

// New returns a Client configured with the given options.
// Defaults: serverURL=http://127.0.0.1:8080, no managed subprocess.
//
// Returns ErrInvalidServerURL if the resolved URL host is not loopback.
func New(opts ...Option) (*Client, error) {
	c := &Client{
		serverURL:        defaultServerURL,
		binaryPath:       defaultBinaryPath,
		host:             defaultHost,
		port:             config.C.JoernDefaultPort,
		pingRetries:      config.C.JoernPingRetries,
		queryTimeout:     defaultQueryTimeout,
		buildTimeout:     defaultBuildTimeout,
		subprocessStderr: io.Discard,
	}
	for _, o := range opts {
		o(c)
	}

	if err := validateServerURL(c.serverURL); err != nil {
		return nil, err
	}

	c.httpClient = &http.Client{
		Timeout: c.queryTimeout,
		Transport: &http.Transport{
			MaxIdleConns:    100,
			IdleConnTimeout: 90 * time.Second,
		},
	}
	return c, nil
}

// Start spawns the joern-server subprocess bound to 127.0.0.1:<port>, waits
// for it to become ready, and returns nil on success.
//
// Start validates port availability before spawning (ErrPortInUse if occupied).
// The server process is monitored by a background goroutine; if it exits
// unexpectedly, all subsequent method calls return ErrJoernCrashed.
//
// Callers must call Stop when the client is no longer needed.
// Returns ErrAlreadyStarted if called a second time without an intervening Stop.
func (c *Client) Start(ctx context.Context) error {
	slog.Info("joern: starting subprocess", slog.String("host", c.host), slog.Int("port", c.port))
	c.mu.Lock()
	if c.cmd != nil {
		c.mu.Unlock()
		return ErrAlreadyStarted
	}
	c.stopping.Store(false)

	if err := checkPortAvailable(ctx, c.host, c.port); err != nil {
		c.mu.Unlock()
		slog.Error("joern: port unavailable", slog.String("host", c.host), slog.Int("port", c.port))
		return err
	}

	// Build the subprocess command. Always bind to loopback.
	// Joern (Homebrew) uses --server mode: joern --server --server-host H --server-port P
	//
	// Use exec.Command (not exec.CommandContext) so the subprocess lifetime is
	// not tied to the Start caller's context. waitReady uses ctx for polling
	// timeout; the process itself lives until Stop() calls SIGTERM/SIGKILL.
	args := []string{
		"--server",
		"--server-host", c.host,
		"--server-port", strconv.Itoa(c.port),
	}
	if c.maxHeapMB > 0 {
		// -J<flag> is the sbt-native-packager launcher's passthrough to the
		// underlying `java` invocation (verified: `joern ... -J-Xmx100m`
		// results in `java ... -Xmx100m` in the actual process args).
		args = append(args, "-J-Xmx"+strconv.Itoa(c.maxHeapMB)+"m")
	}
	//nolint:gosec // binaryPath comes from config, not user input at scan time
	cmd := exec.Command(c.binaryPath, args...)
	cmd.Stdout = io.Discard                               // JVM stdout is startup noise; data arrives via HTTP API
	cmd.Stderr = c.subprocessStderr                       // caller-configurable; defaults to io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // own process group so Stop kills the entire tree

	if err := cmd.Start(); err != nil {
		c.mu.Unlock()
		slog.Error("joern: subprocess start failed", "err", err)
		return fmt.Errorf("joern: start subprocess: %w", err)
	}

	done := make(chan struct{})
	c.cmd = cmd
	c.done = done
	c.crashed.Store(false)
	c.mu.Unlock()

	// Crash watcher: signals any in-flight call that the process is gone.
	go func() {
		defer close(done)
		_ = cmd.Wait() //nolint:errcheck // exit status reported via crashed flag
		c.crashed.Store(true)
		if c.stopping.Load() {
			slog.Debug("joern: subprocess exited (stop in progress)")
		} else {
			slog.Warn("joern: subprocess exited unexpectedly")
		}
	}()

	slog.Debug("joern: waiting for server to become ready")
	// Poll /ready until the JVM is warm or context expires.
	if err := c.waitReady(ctx); err != nil {
		slog.Error("joern: server did not become ready", "err", err)
		return err
	}
	slog.Info("joern: server ready", slog.String("url", c.serverURL))
	return nil
}

// Stop sends SIGTERM to the managed subprocess, waits up to the configured
// stop timeout, then escalates to SIGKILL. Stop is idempotent and safe to
// call even if Start was never called (returns ErrNotManaged in that case).
//
// Always cleans up internal state so the client can be restarted via Start.
func (c *Client) Stop(ctx context.Context) error {
	slog.Debug("joern: stopping subprocess")
	c.mu.Lock()
	cmd := c.cmd
	done := c.done
	c.cmd = nil
	c.done = nil
	c.mu.Unlock()

	if cmd == nil || cmd.Process == nil {
		return ErrNotManaged
	}

	// Mark before signalling so the crash-watcher goroutine (which races this
	// call) logs the exit as an expected shutdown, not a crash.
	c.stopping.Store(true)

	pid := cmd.Process.Pid

	// Graceful shutdown: signal the entire process group so SIGTERM reaches
	// the JVM (the wrapper script is only the process-group leader).
	_ = syscall.Kill(-pid, syscall.SIGTERM) //nolint:errcheck

	timeout := time.NewTimer(defaultStopTimeout)
	defer timeout.Stop()

	select {
	case <-done:
		slog.Debug("joern: subprocess stopped cleanly")
		return nil
	case <-timeout.C:
	case <-ctx.Done():
	}

	// Escalate to SIGKILL on the process group.
	slog.Warn("joern: subprocess did not stop gracefully, sending SIGKILL")
	_ = syscall.Kill(-pid, syscall.SIGKILL) //nolint:errcheck
	<-done
	return nil
}

// Ping verifies that the Joern HTTP server is reachable and accepting queries.
// Returns ErrJoernCrashed if the managed subprocess has exited, or
// ErrJoernUnreachable if all retry attempts fail.
//
// Ping sends a trivial "1+1" expression via POST /query + GET /result/{uuid}.
// Joern does not expose a /ready or /health endpoint.
func (c *Client) Ping(ctx context.Context) error {
	if c.crashed.Load() {
		return ErrJoernCrashed
	}

	var lastErr error
	for i := 0; i < c.pingRetries; i++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("joern: ping cancelled: %w", err)
		}

		pingCtx, cancel := context.WithTimeout(ctx, defaultPingTimeout)
		err := c.doQueryPing(pingCtx)
		cancel()
		if err == nil {
			return nil
		} else { //nolint:revive // keep lastErr in scope
			lastErr = err
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("joern: ping cancelled: %w", ctx.Err())
		case <-time.After(defaultPingInterval):
		}
	}
	return fmt.Errorf("%w: %w", ErrJoernUnreachable, lastErr)
}

// PreFlagSinks scans source files for dangerous sink patterns using the
// language-specific taint taxonomy. The pre-flagged sinks are cached and
// returned by PreFlaggedSinks(). This runs before the CPG build so sinks
// are always in scope regardless of module segmentation mode.
//
// Scanning is best-effort: unreadable files and unsupported languages are
// silently skipped. Results are stored on the Client; PreFlaggedSinks() on
// the graph reads from the same cache.
func (c *Client) PreFlagSinks(ctx context.Context, files []string) error {
	slog.Debug("joern: PreFlagSinks starting", slog.Int("files", len(files)))
	var sinks []TaintSink

	for _, f := range files {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		lang, ok := DetectLanguage(f)
		if !ok {
			continue
		}
		cfg, ok := TaintConfigs[lang]
		if !ok {
			continue
		}

		content, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		lines := strings.Split(string(content), "\n")
		for i, line := range lines {
			for _, sink := range cfg.Sinks {
				idx := strings.Index(line, sink.Name)
				if idx < 0 {
					continue
				}
				// Confirm it looks like a function call: optional whitespace then '('
				rest := strings.TrimSpace(line[idx+len(sink.Name):])
				if strings.HasPrefix(rest, "(") {
					sinks = append(sinks, TaintSink{
						Kind: sink.Kind,
						File: f,
						Line: i + 1,
					})
					break
				}
			}
		}
	}

	slog.Debug("joern: PreFlagSinks done", slog.Int("sinks_found", len(sinks)))
	c.preFlaggedMu.Lock()
	c.preFlaggedSinks = sinks
	c.preFlaggedMu.Unlock()
	return nil
}

// Version returns "unknown" — version checking is skipped.
func (c *Client) Version(_ context.Context) (string, error) {
	return "unknown", nil
}

// PreFlaggedSinks returns the cached pre-flagged sink list populated by
// PreFlagSinks. Safe to call concurrently.
func (c *Client) PreFlaggedSinks() []TaintSink {
	c.preFlaggedMu.Lock()
	defer c.preFlaggedMu.Unlock()
	out := make([]TaintSink, len(c.preFlaggedSinks))
	copy(out, c.preFlaggedSinks)
	return out
}

// VersionSnapshotPath returns the version-file path for a given project ID.
// The version file lives beside the CPG snapshot at ~/.zerotrust/{projectID}.version.
func VersionSnapshotPath(projectID string) string {
	home, _ := os.UserHomeDir()
	if home == "" {
		return filepath.Join(".zerotrust", projectID+".version")
	}
	return filepath.Join(home, ".zerotrust", projectID+".version")
}

// Graph returns a Graph backed by this Joern server instance.
// Queries use context.Background(); use GraphWithContext for cancellation support.
// Graph must be called after BuildCPG (or LoadCPG + IncrementalPatch) completes.
func (c *Client) Graph() *joernGraph {
	return c.newGraph(context.Background())
}

// GraphWithContext returns a Graph that propagates ctx to every Joern query.
// Use this in production so that scan cancellation (Ctrl-C, deadline) aborts
// in-flight CPG queries promptly rather than waiting up to queryTimeout.
func (c *Client) GraphWithContext(ctx context.Context) *joernGraph {
	return c.newGraph(ctx)
}

// newGraph creates a joernGraph with a fresh scan-scoped cache.
// Graph methods always read the DB backend from the Client directly so
// SetDBBackend takes effect for ALL existing graph instances — not just
// graphs created after the call. This is critical for pipelines that create
// the graph before the CPG is built and DB ingestion completes.
func (c *Client) newGraph(ctx context.Context) *joernGraph {
	return &joernGraph{
		client: c,
		ctx:    ctx,
		cache: &joernGraphCache{
			methodCache: make(map[NodeType][]Node),
			edgeCache:   make(map[string][]Edge),
		},
	}
}

// waitReady polls POST /query with a trivial expression until the server
// accepts it or the context is cancelled. Each ping attempt is bounded by
// pingAttemptTimeout so a query submitted during REPL initialization (which
// never completes) does not block the retry loop.
//
// Joern does not expose /ready or /health.
func (c *Client) waitReady(ctx context.Context) error {
	for i := 0; i < c.pingRetries; i++ {
		if ctx.Err() != nil {
			return fmt.Errorf("joern: wait-ready cancelled: %w", ctx.Err())
		}
		if c.crashed.Load() {
			return ErrJoernCrashed
		}

		pingCtx, cancel := context.WithTimeout(ctx, defaultPingTimeout)
		err := c.doQueryPing(pingCtx)
		cancel()
		if err == nil {
			return nil
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("joern: wait-ready cancelled: %w", ctx.Err())
		case <-time.After(defaultPingInterval):
		}
	}
	return ErrJoernUnreachable
}

// checkPortAvailable verifies that host:port is not already bound.
// This prevents Start from silently attaching to an unknown existing process.
// There is an unavoidable TOCTOU window between this check and the actual bind;
// that is documented and accepted — the check catches the common case.
func checkPortAvailable(ctx context.Context, host string, port int) error {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrPortInUse, addr)
	}
	_ = ln.Close() //nolint:errcheck
	return nil
}

// validateServerURL ensures the URL host is a loopback address.
// This enforces the security contract that Joern is never contacted over the
// network — all CPG data stays on the local machine.
func validateServerURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("%w: parse %q: %v", ErrInvalidServerURL, rawURL, err)
	}
	h := u.Hostname()
	switch h {
	case "localhost", "127.0.0.1", "::1":
		return nil
	default:
		return fmt.Errorf("%w: got %q", ErrInvalidServerURL, h)
	}
}
