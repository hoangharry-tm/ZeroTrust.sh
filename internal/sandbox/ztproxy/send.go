package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	// maxSendInput bounds the JSON request read from stdin.
	maxSendInput = 64 << 20
	// maxSendBody bounds the response body returned to the host. Larger
	// bodies are truncated to this size.
	maxSendBody = 16 << 20
	// defaultSendTimeout applies when the host does not pass one.
	defaultSendTimeout = 30 * time.Second
)

// sendInput is what the host writes to `ztproxy send`'s stdin.
type sendInput struct {
	Request   httpRequest `json:"request"`
	TimeoutMS int64       `json:"timeout_ms,omitempty"`
}

// sendOutput is what `ztproxy send` writes to stdout. Exactly one of Response
// and Error is set. Error means no HTTP response came back at all (the proxy
// was unreachable or the request was malformed); an HTTP error status is a
// normal Response.
type sendOutput struct {
	Response *httpResponse `json:"response,omitempty"`
	Error    string        `json:"error,omitempty"`
}

func runSend(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	var in sendInput
	dec := json.NewDecoder(io.LimitReader(stdin, maxSendInput))
	if err := dec.Decode(&in); err != nil {
		return fmt.Errorf("decode request: %w", err)
	}
	timeout := defaultSendTimeout
	if in.TimeoutMS > 0 {
		timeout = time.Duration(in.TimeoutMS) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var out sendOutput
	resp, err := send(ctx, newSendClient(), in.Request)
	if err != nil {
		out.Error = err.Error()
	} else {
		out.Response = resp
	}
	return json.NewEncoder(stdout).Encode(out)
}

// newSendClient returns a client that reports the target's response verbatim:
// no redirect following, no transparent decompression, no proxy env vars, no
// connection reuse.
func newSendClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:              nil,
			DisableCompression: true,
			DisableKeepAlives:  true,
		},
	}
}

func send(ctx context.Context, client *http.Client, r httpRequest) (*httpResponse, error) {
	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if len(r.Body) > 0 {
		body = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.URL, body)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	for k, vs := range r.Headers {
		if strings.EqualFold(k, "Host") {
			if len(vs) > 0 {
				req.Host = vs[0]
			}
			continue
		}
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if _, ok := req.Header["User-Agent"]; !ok {
		// An empty value tells net/http not to add its default User-Agent, so
		// the target sees only the headers the caller chose.
		req.Header.Set("User-Agent", "")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxSendBody))
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("read response body: %w", err)
	}
	return &httpResponse{Status: resp.StatusCode, Headers: resp.Header, Body: b}, nil
}
