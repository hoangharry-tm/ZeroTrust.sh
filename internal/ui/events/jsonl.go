package events

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxLineBytes caps one events.jsonl line. The contract truncates Detail to
// 2 KiB; the other fields are short, so a line far beyond this is corrupt or
// hostile and is rejected instead of buffered.
const MaxLineBytes = 64 << 10

// ErrNotObject reports a line that is valid or invalid JSON but not an
// object (null, an array, a string, a number).
var ErrNotObject = errors.New("events: line is not a JSON object")

// ErrLineTooLong reports a line over the Reader's cap.
var ErrLineTooLong = errors.New("events: line exceeds size cap")

// ErrTruncated reports a final line that has no newline and does not parse:
// the writer was interrupted mid-line. Every complete event before it is
// still returned.
var ErrTruncated = errors.New("events: truncated last line")

// LineError locates a problem in an events.jsonl stream. Err is
// ErrLineTooLong, ErrTruncated, ErrNotObject or the JSON decoding error.
type LineError struct {
	Line int // 1-based line number
	Err  error
}

func (e *LineError) Error() string { return fmt.Sprintf("events.jsonl line %d: %v", e.Line, e.Err) }

func (e *LineError) Unwrap() error { return e.Err }

// Reader streams Events from an events.jsonl stream, one JSON object per
// line. Blank lines are skipped and unknown fields are ignored (a newer engine
// may add some). Lines are decoded as data only; nothing in them is
// interpreted further.
type Reader struct {
	br     *bufio.Reader
	max    int
	line   int
	err    error // sticky
	buffer []byte
}

// NewReader returns a Reader over r with the MaxLineBytes cap.
func NewReader(r io.Reader) *Reader { return NewReaderSize(r, MaxLineBytes) }

// NewReaderSize returns a Reader over r that rejects lines longer than
// maxLine bytes (excluding the LF or CRLF). maxLine <= 0 means MaxLineBytes.
func NewReaderSize(r io.Reader, maxLine int) *Reader {
	if maxLine <= 0 {
		maxLine = MaxLineBytes
	}
	return &Reader{br: bufio.NewReaderSize(r, 4096), max: maxLine}
}

// Next returns the next Event. At the end of the stream it returns io.EOF.
// A malformed line, an oversized line or a truncated last line returns a
// *LineError; the error is sticky, so reading stops there.
func (r *Reader) Next() (Event, error) {
	for r.err == nil {
		raw, complete, err := r.readLine()
		if err != nil {
			r.err = err
			break
		}
		r.line++
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			if !complete {
				r.err = io.EOF
			}
			continue
		}
		if trimmed[0] != '{' {
			// null, arrays, strings and numbers would decode into a
			// zero-value Event; only an object is an event.
			r.err = &LineError{Line: r.line, Err: ErrNotObject}
			break
		}
		var e Event
		if jerr := json.Unmarshal(trimmed, &e); jerr != nil {
			if !complete {
				r.err = &LineError{Line: r.line, Err: ErrTruncated}
			} else {
				r.err = &LineError{Line: r.line, Err: jerr}
			}
			break
		}
		if !complete {
			// A final line without a newline that still parses is a whole
			// event; the next call reports io.EOF.
			r.err = io.EOF
		}
		return e, nil
	}
	return Event{}, r.err
}

// Line is the number of lines consumed so far (1-based number of the line
// the last event or error came from).
func (r *Reader) Line() int { return r.line }

// readLine returns one line without its newline. complete is false when the
// stream ended before a newline. At a clean end of stream it returns io.EOF.
// An oversized line is consumed only up to the cap before failing.
func (r *Reader) readLine() (line []byte, complete bool, err error) {
	r.buffer = r.buffer[:0]
	for {
		chunk, rerr := r.br.ReadSlice('\n')
		r.buffer = append(r.buffer, chunk...) // grows to at most max + one chunk
		n := len(r.buffer)
		if rerr == nil {
			n-- // the newline does not count
		}
		if n > 0 && r.buffer[n-1] == '\r' {
			n-- // nor the CR of a CRLF (its LF may still be in the next chunk)
		}
		if n > r.max {
			return nil, false, &LineError{Line: r.line + 1, Err: ErrLineTooLong}
		}
		switch {
		case rerr == nil:
			return r.buffer[:len(r.buffer)-1], true, nil
		case errors.Is(rerr, bufio.ErrBufferFull):
			continue
		case errors.Is(rerr, io.EOF):
			if len(r.buffer) == 0 {
				return nil, false, io.EOF
			}
			return r.buffer, false, nil
		default:
			return nil, false, rerr
		}
	}
}

// ReadJSONL reads a whole events.jsonl stream. It returns every event read
// before any problem together with the error, so a caller can show a
// truncated run and say that it is truncated: errors.Is(err, ErrTruncated)
// identifies an interrupted final line. A clean stream returns a nil error.
func ReadJSONL(r io.Reader) ([]Event, error) {
	var out []Event
	rd := NewReader(r)
	for {
		e, err := rd.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, e)
	}
}
