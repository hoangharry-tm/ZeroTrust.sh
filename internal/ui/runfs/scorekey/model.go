// Code in this file is copied verbatim from bench/score/model.go at commit
// 05d50f9 (branch v2): the Confirmed type only, which Normalize takes. It
// will be replaced by a direct import of bench/score when ui/final merges
// into v2.

package scorekey

// Confirmed is one oracle-confirmed finding from run.json .confirmed[].
//
// Known data quirk: a model may resubmit the same vuln many times; only the
// first submission carries a real Route/File/Line, the rest have Route "".
// Identity is therefore derived from Title+Class when Route is empty (see
// normalize.go), never from array position.
type Confirmed struct {
	ID    string `json:"id"`
	Class string `json:"class"` // raw engine class; may be mislabeled (GLM tags all "injection")
	Title string `json:"title"`
	Route string `json:"route"`
	File  string `json:"file"`
	Line  int    `json:"line"`
}
