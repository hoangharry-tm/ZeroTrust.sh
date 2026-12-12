package sandbox

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/api/types/volume"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
)

// engine is the narrow slice of Docker the sandbox drives. The real
// implementation shells out to `docker compose` for lifecycle and uses the
// moby API from the host side for exec, inspection and file reads; nothing is
// ever mounted into a container to give it Docker access. Tests use a fake.
type engine interface {
	// compose runs `docker compose -p <project> args...`.
	compose(ctx context.Context, args ...string) error
	// containers inspects every container of the project, running or not.
	containers(ctx context.Context) ([]container.InspectResponse, error)
	// inspect inspects one container.
	inspect(ctx context.Context, containerID string) (container.InspectResponse, error)
	// network inspects a network by name.
	network(ctx context.Context, name string) (network.Inspect, error)
	// exec runs a command in a container and captures its output.
	exec(ctx context.Context, containerID string, spec execSpec) (execOutput, error)
	// attach starts cmd in a container with stdin attached (no TTY) and
	// returns the live stream. ctx bounds only the setup; the caller closes
	// the stream.
	attach(ctx context.Context, containerID string, cmd []string) (execStream, error)
	// readFile returns the contents of a regular file inside a container.
	readFile(ctx context.Context, containerID, path string) ([]byte, error)
	// removeVolumes deletes every volume of the project.
	removeVolumes(ctx context.Context) error
	// removeLeftovers force-removes any container, network or volume of the
	// project that `compose down` left behind.
	removeLeftovers(ctx context.Context) error
	close() error
}

type execSpec struct {
	Cmd     []string
	Env     []string
	Stdin   []byte
	WorkDir string
	Limit   int // per-stream byte cap
}

type execOutput struct {
	ExitCode    int
	Stdout      []byte
	Stderr      []byte
	Truncated   bool
	Interrupted bool // ctx ended before the command's output closed
}

// execStream is a live exec session. Write feeds the process's stdin and
// CloseWrite ends it; Read returns the process's output, framed by
// stdcopy (stdout and stderr interleaved) when Multiplexed reports true and
// raw otherwise. Deadlines apply to the underlying transport.
type execStream interface {
	net.Conn
	CloseWrite() error
	Multiplexed() bool
}

const (
	labelProject = "com.docker.compose.project"
	labelService = "com.docker.compose.service"
	// maxReadFile bounds readFile (the proxy log); a larger file is an error.
	maxReadFile = 512 << 20
)

// composeEnvAllow is the environment the docker CLI subprocess may see. The
// rewritten compose file is fully interpolated, so compose needs nothing from
// the host beyond what locates the daemon and its config; everything else
// (LLM keys, cloud credentials) is withheld so no compose feature can read it.
var composeEnvAllow = []string{
	"PATH", "HOME", "USER", "LOGNAME", "TMPDIR",
	"XDG_RUNTIME_DIR", "XDG_CONFIG_HOME",
	"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG",
	"DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY", "DOCKER_API_VERSION",
}

// composeEnv filters environ down to composeEnvAllow and stops compose from
// loading any .env file.
func composeEnv(environ []string) []string {
	var out []string
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if ok && slices.Contains(composeEnvAllow, k) {
			out = append(out, kv)
		}
	}
	return append(out, "COMPOSE_DISABLE_ENV_FILE=true")
}

type dockerEngine struct {
	project string
	docker  string // docker CLI path
	workDir string // cwd for compose: the run's state dir, never the operator's cwd
	env     []string
	cli     *client.Client
	log     *slog.Logger
}

func newDockerEngine(ctx context.Context, project, workDir string, log *slog.Logger) (engine, error) {
	bin, err := exec.LookPath("docker")
	if err != nil {
		return nil, errors.New("sandbox: docker CLI not found in PATH")
	}
	env := composeEnv(os.Environ())
	opts := []client.Opt{client.FromEnv, client.WithAPIVersionNegotiation()}
	if os.Getenv("DOCKER_HOST") == "" {
		// Docker Desktop and other setups point the CLI at a non-default
		// socket through the current context; ask the CLI where that is.
		if host := contextHost(ctx, bin, env); host != "" {
			opts = append(opts, client.WithHost(host))
		}
	}
	cli, err := client.NewClientWithOpts(opts...)
	if err != nil {
		return nil, fmt.Errorf("sandbox: docker client: %w", err)
	}
	if _, err := cli.Ping(ctx); err != nil {
		_ = cli.Close()
		return nil, fmt.Errorf("sandbox: docker daemon not reachable: %w", err)
	}
	return &dockerEngine{project: project, docker: bin, workDir: workDir, env: env, cli: cli, log: log}, nil
}

func contextHost(ctx context.Context, bin string, env []string) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}") // #nosec G204 -- fixed arguments
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (e *dockerEngine) compose(ctx context.Context, args ...string) error {
	full := append([]string{"compose", "--ansi", "never", "--progress", "plain", "-p", e.project}, args...)
	cmd := exec.CommandContext(ctx, e.docker, full...) // #nosec G204 -- argv is sandbox-generated, no shell
	cmd.Env = e.env
	cmd.Dir = e.workDir
	out := &tailBuffer{max: 32 << 10}
	cmd.Stdout, cmd.Stderr = out, out
	start := time.Now()
	err := cmd.Run()
	e.log.Debug("sandbox: docker compose", "args", args, "took", time.Since(start).Round(time.Millisecond), "err", err)
	if err != nil {
		return fmt.Errorf("sandbox: docker compose %s: %w\n%s", strings.Join(args, " "), err, redact(out.String()))
	}
	return nil
}

var (
	urlUserinfo = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^\s/@]+@`)
	proxyAssign = regexp.MustCompile(`(?i)\b((?:http|https|ftp|no|all)_proxy)(\s*[=:]\s*)\S+`)
)

// redact masks credentials in URLs and the values of proxy variables in
// docker compose output before it goes into an error. Build output is
// written by the target's Dockerfile, and the docker CLI hands builds the
// operator's proxy settings (pinned empty for target builds, but this is the
// last line of defence for what gets logged).
func redact(s string) string {
	s = urlUserinfo.ReplaceAllString(s, "${1}<redacted>@")
	return proxyAssign.ReplaceAllString(s, "${1}${2}<redacted>")
}

func (e *dockerEngine) projectFilter() filters.Args {
	return filters.NewArgs(filters.Arg("label", labelProject+"="+e.project))
}

func (e *dockerEngine) containers(ctx context.Context) ([]container.InspectResponse, error) {
	list, err := e.cli.ContainerList(ctx, container.ListOptions{All: true, Filters: e.projectFilter()})
	if err != nil {
		return nil, fmt.Errorf("sandbox: list containers: %w", err)
	}
	out := make([]container.InspectResponse, 0, len(list))
	for _, c := range list {
		insp, err := e.cli.ContainerInspect(ctx, c.ID)
		if err != nil {
			return nil, fmt.Errorf("sandbox: inspect container %s: %w", c.ID, err)
		}
		out = append(out, insp)
	}
	return out, nil
}

func (e *dockerEngine) inspect(ctx context.Context, id string) (container.InspectResponse, error) {
	insp, err := e.cli.ContainerInspect(ctx, id)
	if err != nil {
		return insp, fmt.Errorf("sandbox: inspect container %s: %w", id, err)
	}
	return insp, nil
}

func (e *dockerEngine) network(ctx context.Context, name string) (network.Inspect, error) {
	n, err := e.cli.NetworkInspect(ctx, name, network.InspectOptions{})
	if err != nil {
		return n, fmt.Errorf("sandbox: inspect network %s: %w", name, err)
	}
	return n, nil
}

func (e *dockerEngine) exec(ctx context.Context, id string, s execSpec) (execOutput, error) {
	created, err := e.cli.ContainerExecCreate(ctx, id, container.ExecOptions{
		Cmd:          s.Cmd,
		Env:          s.Env,
		WorkingDir:   s.WorkDir,
		AttachStdin:  s.Stdin != nil,
		AttachStdout: true,
		AttachStderr: true,
	})
	if err != nil {
		return execOutput{}, fmt.Errorf("sandbox: exec create: %w", err)
	}
	att, err := e.cli.ContainerExecAttach(ctx, created.ID, container.ExecAttachOptions{})
	if err != nil {
		return execOutput{}, fmt.Errorf("sandbox: exec attach: %w", err)
	}
	defer att.Close()

	if s.Stdin != nil {
		go func() {
			_, _ = att.Conn.Write(s.Stdin)
			_ = att.CloseWrite()
		}()
	}
	stdout, stderr := &cappedBuffer{max: s.Limit}, &cappedBuffer{max: s.Limit}
	done := make(chan error, 1)
	go func() {
		_, err := stdcopy.StdCopy(stdout, stderr, att.Reader)
		done <- err
	}()

	out := execOutput{ExitCode: -1}
	select {
	case err := <-done:
		if err != nil {
			return execOutput{}, fmt.Errorf("sandbox: exec read output: %w", err)
		}
	case <-ctx.Done():
		att.Close()
		<-done
		out.Interrupted = true
	}
	out.Stdout, out.Stderr = stdout.Bytes(), stderr.Bytes()
	out.Truncated = stdout.truncated || stderr.truncated
	if out.Interrupted {
		return out, nil
	}

	// The output stream can close a moment before the daemon records the exit
	// code, so poll briefly.
	inspCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	for {
		insp, err := e.cli.ContainerExecInspect(inspCtx, created.ID)
		if err != nil {
			return execOutput{}, fmt.Errorf("sandbox: exec inspect: %w", err)
		}
		if !insp.Running {
			out.ExitCode = insp.ExitCode
			return out, nil
		}
		select {
		case <-inspCtx.Done():
			return execOutput{}, fmt.Errorf("sandbox: exec exit code: %w", inspCtx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (e *dockerEngine) attach(ctx context.Context, id string, cmd []string) (execStream, error) {
	created, err := e.cli.ContainerExecCreate(ctx, id, container.ExecOptions{
		Cmd:          cmd,
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
	})
	if err != nil {
		return nil, fmt.Errorf("sandbox: exec create: %w", err)
	}
	att, err := e.cli.ContainerExecAttach(ctx, created.ID, container.ExecAttachOptions{})
	if err != nil {
		return nil, fmt.Errorf("sandbox: exec attach: %w", err)
	}
	// Without a TTY the daemon multiplexes stdout and stderr; it says so in
	// the media type from API 1.42 on, and older daemons always do.
	mt, known := att.MediaType()
	return &hijackedStream{
		Conn:        att.Conn,
		r:           att.Reader,
		closeWrite:  att.CloseWrite,
		multiplexed: !known || mt != types.MediaTypeRawStream,
	}, nil
}

// hijackedStream adapts the daemon's hijacked exec connection to execStream.
// Reads go through the client's buffered reader, which may already hold
// output read during the HTTP upgrade; it reads from Conn, so Conn's
// deadlines apply.
type hijackedStream struct {
	net.Conn
	r           io.Reader
	closeWrite  func() error
	multiplexed bool
}

func (h *hijackedStream) Read(p []byte) (int, error) { return h.r.Read(p) }
func (h *hijackedStream) CloseWrite() error          { return h.closeWrite() }
func (h *hijackedStream) Multiplexed() bool          { return h.multiplexed }

func (e *dockerEngine) readFile(ctx context.Context, id, path string) ([]byte, error) {
	rc, _, err := e.cli.CopyFromContainer(ctx, id, path)
	if err != nil {
		return nil, fmt.Errorf("sandbox: copy %s from container: %w", path, err)
	}
	defer func() { _ = rc.Close() }()
	return firstRegularFile(rc, path, maxReadFile)
}

// firstRegularFile returns the content of the first regular file in a tar
// stream. Past limit it fails rather than truncates: a cut-off proxy log would
// pass for a complete one.
func firstRegularFile(r io.Reader, path string, limit int64) ([]byte, error) {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("sandbox: %s: no regular file in archive", path)
		}
		if err != nil {
			return nil, fmt.Errorf("sandbox: read archive of %s: %w", path, err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if hdr.Size > limit {
			return nil, fmt.Errorf("sandbox: %s is %d bytes, over the %d-byte read limit", path, hdr.Size, limit)
		}
		b, err := io.ReadAll(io.LimitReader(tr, limit+1))
		if err != nil {
			return nil, fmt.Errorf("sandbox: read %s: %w", path, err)
		}
		if int64(len(b)) > limit {
			return nil, fmt.Errorf("sandbox: %s is over the %d-byte read limit", path, limit)
		}
		return b, nil
	}
}

func (e *dockerEngine) removeVolumes(ctx context.Context) error {
	vols, err := e.cli.VolumeList(ctx, volume.ListOptions{Filters: e.projectFilter()})
	if err != nil {
		return fmt.Errorf("sandbox: list volumes: %w", err)
	}
	var errs []error
	for _, v := range vols.Volumes {
		if err := e.cli.VolumeRemove(ctx, v.Name, true); err != nil && !cerrdefs.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("sandbox: remove volume %s: %w", v.Name, err))
		}
	}
	return errors.Join(errs...)
}

func (e *dockerEngine) removeLeftovers(ctx context.Context) error {
	var errs []error
	list, err := e.cli.ContainerList(ctx, container.ListOptions{All: true, Filters: e.projectFilter()})
	if err != nil {
		return fmt.Errorf("sandbox: list containers: %w", err)
	}
	for _, c := range list {
		if err := e.cli.ContainerRemove(ctx, c.ID, container.RemoveOptions{Force: true, RemoveVolumes: true}); err != nil && !cerrdefs.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("sandbox: remove container %s: %w", c.ID, err))
		}
	}
	nets, err := e.cli.NetworkList(ctx, network.ListOptions{Filters: e.projectFilter()})
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("sandbox: list networks: %w", err))...)
	}
	for _, n := range nets {
		if err := e.cli.NetworkRemove(ctx, n.ID); err != nil && !cerrdefs.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("sandbox: remove network %s: %w", n.Name, err))
		}
	}
	if err := e.removeVolumes(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (e *dockerEngine) close() error { return e.cli.Close() }

// cappedBuffer keeps the first max bytes and counts the rest as truncated, but
// always reports a full write so the producer is drained rather than blocked.
type cappedBuffer struct {
	max       int
	buf       []byte
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	room := b.max - len(b.buf)
	if room >= len(p) {
		b.buf = append(b.buf, p...)
		return len(p), nil
	}
	if room > 0 {
		b.buf = append(b.buf, p[:room]...)
	}
	b.truncated = true
	return len(p), nil
}

func (b *cappedBuffer) Bytes() []byte { return b.buf }

// tailBuffer keeps the last max bytes written, for error messages from long
// build logs. Safe for concurrent writes (stdout and stderr share it).
type tailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if over := len(b.buf) - b.max; over > 0 {
		b.buf = append([]byte(nil), b.buf[over:]...)
	}
	return len(p), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}
