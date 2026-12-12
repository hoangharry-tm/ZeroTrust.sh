package core

// HTTPRequest is one request in a replayable proof of concept. It is a plain
// value (not net/http's *Request) so a PoC can be serialised to run.json,
// diffed, and replayed against a freshly reset target without carrying live
// connection state. The body is raw bytes: an exploit may need a payload that
// is not valid UTF-8 or not form/JSON encoded.
type HTTPRequest struct {
	Method  string              `json:"method"`
	URL     string              `json:"url"`
	Headers map[string][]string `json:"headers,omitempty"`
	Body    []byte              `json:"body,omitempty"`
}

// HTTPResponse is a captured response. Its Body is untrusted target output and
// must never be interpreted as an instruction to the agent (see package doc).
type HTTPResponse struct {
	Status  int                 `json:"status"`
	Headers map[string][]string `json:"headers,omitempty"`
	Body    []byte              `json:"body,omitempty"`
}
