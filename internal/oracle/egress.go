package oracle

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// hopHeaders are the hop-by-hop headers a forward proxy must not pass on.
var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// removeHopHeaders deletes the hop-by-hop headers from h: the fixed set, and any
// header its Connection field names (RFC 9110, section 7.6.1).
func removeHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopHeaders {
		h.Del(name)
	}
}

// egressProxy is the in-process HTTP forward proxy the victim browser sends all
// of its traffic through (Chrome's --proxy-server, with loopback no longer
// bypassed). It forwards only plain-HTTP requests to the target origin and
// refuses everything else with 403 — any other origin, and every CONNECT tunnel
// (which is also how Chrome would carry HTTPS and WebSockets). Because the proxy
// is browser-wide, it confines every target Chrome opens: popups, new tabs,
// dedicated, shared and service workers — not only the page that the Fetch
// interception is attached to.
//
// It fails closed: an HTTPS target cannot be visited until the Wave-2 browser
// runs inside the sandbox, where network isolation does this job.
type egressProxy struct {
	origin    string
	onBlock   func(string)
	ln        net.Listener
	srv       *http.Server
	transport *http.Transport
}

// startEgressProxy binds the proxy on an ephemeral loopback port and starts
// serving. onBlock is told about each refused request.
func startEgressProxy(ctx context.Context, origin string, onBlock func(string)) (*egressProxy, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &egressProxy{
		origin:  origin,
		onBlock: onBlock,
		ln:      ln,
		// A zero Transport never consults proxy environment variables, so the
		// forwarded request goes straight to the target and nowhere else. It
		// also never follows redirects: Chrome does, through this proxy again.
		transport: &http.Transport{},
	}
	p.srv = &http.Server{Handler: p, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = p.srv.Serve(ln) }()
	return p, nil
}

// url is the proxy address in the form Chrome's --proxy-server expects.
func (p *egressProxy) url() string { return "http://" + p.ln.Addr().String() }

// close stops the proxy and drops its upstream connections.
func (p *egressProxy) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = p.srv.Shutdown(ctx)
	p.transport.CloseIdleConnections()
}

// ServeHTTP forwards a request to the target origin, or refuses it.
func (p *egressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect || !r.URL.IsAbs() || !sameOrigin(r.URL.String(), p.origin) {
		dest := r.URL.String()
		if r.Method == http.MethodConnect {
			dest = "CONNECT " + r.Host
		}
		if p.onBlock != nil {
			p.onBlock(dest)
		}
		http.Error(w, "blocked by victim-browser egress policy", http.StatusForbidden)
		return
	}

	out := r.Clone(r.Context())
	out.RequestURI = ""
	removeHopHeaders(out.Header)
	resp, err := p.transport.RoundTrip(out)
	if err != nil {
		http.Error(w, "target unreachable", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	removeHopHeaders(resp.Header)
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
