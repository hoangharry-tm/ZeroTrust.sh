package core

import (
	"context"
	"net"
	"time"
)

// The two confirmation primitives below run inside the sandbox, not on the
// host. On Docker Desktop the host cannot route into the sandbox's internal
// networks, and any path that let it would also be a path out, so a host-side
// listener could never receive a target's callback and a host-side browser
// could never load a target page. The sandbox therefore runs them as harness
// containers and exposes them to the oracle layer through these narrow
// interfaces; the oracle keeps all judgement (token issuance, origin rules,
// probe detection) on the host.

// OOBRecord is one raw request the in-sandbox out-of-band sink received. The
// sink records every request without judging it; the oracle decides which
// records carry a token it issued. Every string field is untrusted (the
// target, or whatever reached the sink, chose it).
type OOBRecord struct {
	// Seq is the sink's arrival counter, strictly increasing within one
	// sandbox. It orders records without relying on wall-clock time.
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`
	Protocol string    `json:"protocol"` // "http"
	Method   string    `json:"method,omitempty"`
	URI      string    `json:"uri,omitempty"`  // request target as received
	Host     string    `json:"host,omitempty"` // Host header as received
	SrcIP    string    `json:"src_ip,omitempty"`
}

// OOBSink is the sandbox side of out-of-band confirmation: a harness container
// attached only to the target network, so the only things that can reach it
// are target services. The logging proxy is also on that network, but it
// forwards only to the target entrypoint, so the attacker cannot reach the
// sink through it.
type OOBSink interface {
	// OOBCallbackBase is the base URL a target service uses to reach the sink
	// (scheme://host:port, no trailing slash). Valid between Boot and
	// Teardown.
	OOBCallbackBase() string
	// OOBRecords returns every request the sink has recorded, in arrival
	// order. The sink bounds what it keeps, so a target cannot exhaust memory
	// or disk through it.
	OOBRecords(ctx context.Context) ([]OOBRecord, error)
}

// BrowserHost carries the Chrome DevTools protocol to the victim browser that
// runs inside the sandbox. The browser's DevTools endpoint listens only on the
// loopback interface of its own container, so no network peer (the attacker
// container included) can drive it; the host reaches it through the container
// runtime instead.
type BrowserHost interface {
	// DialBrowser opens a fresh byte stream to the victim browser's DevTools
	// HTTP/WebSocket endpoint. Each call is an independent connection; closing
	// it releases the underlying transport.
	DialBrowser(ctx context.Context) (net.Conn, error)
}
