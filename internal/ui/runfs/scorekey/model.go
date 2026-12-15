// Code in this file is copied verbatim from bench/score/model.go at commit
// ec32768 (branch v2): the Confirmed type only, which Normalize takes. The
// scorer's pocFile and pocRoute, which read the PoC file, are not copied:
// runfs does that read, confined to the run directory (runfs.RunConfirmed's
// PoCRoute), and gives Normalize the route it returns. It will be replaced
// by a direct import of bench/score when ui/final merges into v2.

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

	// PoCPath is the PoC file path relative to the run directory
	// ("pocs/<id>.json"); the full PoC lives there, not in run.json.
	PoCPath string `json:"poc_path"`
	// PoCRoute is the first request URL of the PoC, read from PoCPath by
	// LoadRunJSON. It is the fallback route for a finding whose own route and
	// title name no path. Not part of run.json; empty when the PoC is absent.
	PoCRoute string `json:"-"`
}
