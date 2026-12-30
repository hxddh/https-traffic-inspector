package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hxddh/https-traffic-inspector/v5/internal/body"
)

// bodySampler wraps a body so its content can be logged without holding up
// delivery. Bytes are copied into an internal buffer, capped at limit, as the
// consumer reads them; onDone fires exactly once when the body ends.
//
// incomplete reports that the body stopped short of its end: capture overflowed
// the limit, the stream failed, or the consumer closed it before EOF (a client
// that disconnected mid-download). Either way the sample is only a prefix.
//
// This replaces reading a fixed prefix with io.ReadFull. ReadFull only returns
// once the buffer is full or the stream ends, so a body that trickles — an SSE
// feed, a chunked upload, a slow download — was withheld in full until the far
// end closed. Sampling alongside the copy keeps delivery immediate.
const streamTailMax = 16 << 10

type bodySampler struct {
	rc       io.ReadCloser
	limit    int
	expect   int64 // declared length, or -1 when unknown
	keepTail bool  // retain a rolling tail past limit for uncompressed event streams
	onDone   func(raw, tail []byte, tailCut, incomplete bool, total int64, firstByte time.Time, end bodyEnd)

	mu        sync.Mutex
	buf       bytes.Buffer
	tail      []byte
	tailCut   bool
	total     int64
	firstByte time.Time
	overflow  bool
	fired     bool

	created  time.Time
	lastRead time.Time // when the last Read returned
	flow     bodyFlow
}

// bodyFlow is how a body's bytes arrived over time.
type bodyFlow struct {
	elapsed  time.Duration // from the start of the body to its end
	gap      time.Duration // the longest wait for more of it
	gapAt    int64         // bytes seen before that wait
	byReader bool          // it was the body's reader that paused, not its source
	lastByte time.Time
}

func newBodySampler(rc io.ReadCloser, limit int, expect int64, keepTail bool, onDone func(raw, tail []byte, tailCut, incomplete bool, total int64, firstByte time.Time, end bodyEnd)) *bodySampler {
	return &bodySampler{created: time.Now(), rc: rc, limit: limit, expect: expect, keepTail: keepTail, onDone: onDone}
}

func (s *bodySampler) Read(p []byte) (int, error) {
	asked := time.Now()
	n, err := s.rc.Read(p)
	got := time.Now()
	s.mu.Lock()
	if wait := got.Sub(asked); wait > s.flow.gap {
		s.flow.gap, s.flow.gapAt, s.flow.byReader = wait, s.total, false
	}
	if !s.lastRead.IsZero() {
		if pause := asked.Sub(s.lastRead); pause > s.flow.gap {
			s.flow.gap, s.flow.gapAt, s.flow.byReader = pause, s.total, true
		}
	}
	s.lastRead = got
	s.mu.Unlock()
	if n > 0 {
		s.mu.Lock()
		if s.total == 0 {
			s.firstByte = got
		}
		s.flow.lastByte = got
		s.total += int64(n)
		var over []byte
		if room := s.limit - s.buf.Len(); room > 0 {
			if n <= room {
				s.buf.Write(p[:n])
			} else {
				s.buf.Write(p[:room])
				over = p[room:n]
				s.overflow = true
			}
		} else {
			over = p[:n]
			s.overflow = true
		}
		if len(over) > 0 && s.keepTail {
			s.appendTail(over)
		}
		s.mu.Unlock()
	}
	if err != nil {
		var readErr error
		if err != io.EOF {
			readErr = err
		}
		s.fire(err == io.EOF, readErr)
	}
	return n, err
}

func (s *bodySampler) appendTail(p []byte) {
	if len(p) >= streamTailMax {
		s.tail = append(s.tail[:0], p[len(p)-streamTailMax:]...)
		s.tailCut = true
		return
	}
	if drop := len(s.tail) + len(p) - streamTailMax; drop > 0 {
		copy(s.tail, s.tail[drop:])
		s.tail = s.tail[:len(s.tail)-drop]
		s.tailCut = true
	}
	s.tail = append(s.tail, p...)
}

func (s *bodySampler) Close() error {
	s.fire(false, nil) // a no-op if EOF was already seen
	return s.rc.Close()
}

// fire delivers the sample once, whether the body ended in EOF, an error, or a
// Close by a consumer that stopped reading early.
func (s *bodySampler) fire(reachedEOF bool, readErr error) {
	s.mu.Lock()
	if s.fired {
		s.mu.Unlock()
		return
	}
	s.fired = true
	s.flow.elapsed = time.Since(s.created)
	raw := make([]byte, s.buf.Len())
	copy(raw, s.buf.Bytes())
	var tail []byte
	if len(s.tail) > 0 {
		tail = make([]byte, len(s.tail))
		copy(tail, s.tail)
	}
	tailCut := s.tailCut
	// A body that delivered its whole declared length is complete even if
	// its consumer stopped before reading EOF.
	whole := reachedEOF || (s.expect >= 0 && s.total == s.expect)
	incomplete := s.overflow || !whole
	// Why a body that did not reach its end stopped: its stream failed, or
	// whoever was reading it closed it first. A capture that only overflowed
	// its limit is not a cut body.
	var end bodyEnd
	if !whole {
		end = bodyEnd{err: readErr, closedEarly: readErr == nil, expect: s.expect}
	}
	total := s.total
	first := s.firstByte
	cb := s.onDone
	s.mu.Unlock()

	if cb != nil {
		cb(raw, tail, tailCut, incomplete, total, first, end)
	}
}

// bodyEnd describes a body that stopped before its end: err is the read
// error that ended it, or closedEarly that its reader closed it first.
// The zero value means the body ended normally.
type bodyEnd struct {
	err         error
	closedEarly bool
	expect      int64 // declared length, or -1
}

// sampleBody installs a sampler on *bodyp and returns. onDone is invoked when
// the body completes — immediately when there is no body at all, so callers can
// rely on it firing exactly once.
func sampleBody(bodyp *io.ReadCloser, h http.Header, length int64, onDone func(bodyView)) {
	sampleBodyFor(bodyp, h, length, captureLimitFor(h, 0, false), onDone)
}

// sampleRequestBody and sampleResponseBody keep only as much of a body as
// the active outputs need.
func sampleRequestBody(bodyp *io.ReadCloser, h http.Header, length int64, onDone func(bodyView)) {
	sampleBodyFor(bodyp, h, length, captureLimitFor(h, 0, true), onDone)
}

func sampleResponseBody(bodyp *io.ReadCloser, h http.Header, length int64, status int, onDone func(bodyView)) {
	sampleBodyFor(bodyp, h, length, captureLimitFor(h, status, false), onDone)
}

func sampleBodyFor(bodyp *io.ReadCloser, h http.Header, length int64, limit int, onDone func(bodyView)) {
	// http.NoBody must stay as it is. Wrapped, it no longer reads as empty to
	// the transport, which then forwards a Content-Length: 0 POST or PUT as
	// Transfer-Encoding: chunked -- a request S3 and others reject.
	if bodyp == nil || *bodyp == nil || *bodyp == http.NoBody {
		onDone(bodyView{})
		return
	}
	ct := h.Get("Content-Type")
	uncompressedStream := len(body.SplitEncodings(h.Get("Content-Encoding"))) == 0 &&
		(body.IsSSE(ct) || body.IsNDJSON(ct)) && limit > 0
	var s *bodySampler
	s = newBodySampler(*bodyp, limit, length, uncompressedStream, func(raw, tail []byte, tailCut, incomplete bool, total int64, firstByte time.Time, end bodyEnd) {
		var stitched []byte
		if len(tail) > 0 && uncompressedStream {
			stitched = stitchStreamSample(ct, raw, tail, tailCut)
		}
		v := decodeBody(h, raw, stitched, incomplete)
		v.Raw, v.StreamSample, v.RawTruncated, v.Size, v.FirstByteAt = raw, stitched, incomplete, total, firstByte
		v.End, v.Flow = end, s.flow
		onDone(v)
	})
	*bodyp = s
}

func stitchStreamSample(ct string, raw, tail []byte, tailCut bool) []byte {
	if !tailCut {
		out := make([]byte, 0, len(raw)+len(tail))
		out = append(out, raw...)
		out = append(out, tail...)
		return out
	}
	if body.IsSSE(ct) {
		head := raw
		if i := lastSSEBoundary(head); i > 0 {
			head = head[:i]
		}
		rest := tail
		if j := firstSSEBoundaryEnd(rest); j > 0 && j < len(rest) {
			rest = rest[j:]
		} else if nl := bytes.IndexByte(rest, '\n'); nl >= 0 && nl+1 < len(rest) {
			rest = rest[nl+1:]
		}
		out := make([]byte, 0, len(head)+2+len(rest))
		out = append(out, head...)
		out = append(out, '\n', '\n')
		out = append(out, rest...)
		return out
	}
	head := raw
	if i := bytes.LastIndexByte(head, '\n'); i > 0 {
		head = head[:i]
	}
	rest := tail
	if nl := bytes.IndexByte(rest, '\n'); nl >= 0 && nl+1 < len(rest) {
		rest = rest[nl+1:]
	}
	out := make([]byte, 0, len(head)+1+len(rest))
	out = append(out, head...)
	out = append(out, '\n')
	out = append(out, rest...)
	return out
}

func lastSSEBoundary(b []byte) int {
	if i := bytes.LastIndex(b, []byte("\n\n")); i >= 0 {
		return i
	}
	return bytes.LastIndex(b, []byte("\r\n\r\n"))
}

func firstSSEBoundaryEnd(b []byte) int {
	iNN := bytes.Index(b, []byte("\n\n"))
	iRN := bytes.Index(b, []byte("\r\n\r\n"))
	switch {
	case iNN >= 0 && (iRN < 0 || iNN < iRN):
		return iNN + 2
	case iRN >= 0:
		return iRN + 4
	default:
		return -1
	}
}

// captureLimitFor reports how many bytes of a body to keep, which depends on
// what the active outputs will do with it. Keeping a full capture of every
// body made the summary -- the default off a terminal -- use nearly seven
// times the memory of the text output for parallel downloads, although it
// shows no body at all.
//
//   - sessions store the bytes: up to --max-capture.
//   - Text and the TUI show a prefix: --max-body, or --max-capture for a
//     compressed body, which must be decoded from its start.
//   - The summary only reads an error response's JSON for its code, or event
//     streams / --fail-on app_error responses for soft errors.
//   - JSON parses JSON and gRPC bodies, shows a prefix of text, and gives
//     only the size of anything else.
func captureLimitFor(h http.Header, status int, isRequest bool) int {
	if recordMode {
		return captureMaxBody
	}
	ct := h.Get("Content-Type")
	encoded := len(body.SplitEncodings(h.Get("Content-Encoding"))) > 0
	_, isMulti := body.MultipartBoundary(ct)
	switch {
	case summaryMode && !tuiMode:
		if isRequest && body.LooksLikeJSONType(ct) && !encoded {
			// Enough to name the call of a JSON-RPC request.
			return min(rpcCaptureMax, captureMaxBody)
		}
		if !isRequest && (body.IsSSE(ct) || body.IsNDJSON(ct)) {
			return captureMaxBody
		}
		if !isRequest && runStats != nil && runStats.failOn.MatchAppError() && (ct == "" || body.LooksLikeJSONType(ct)) {
			return captureMaxBody
		}
		if !isRequest && status >= 400 && (ct == "" || body.LooksLikeJSONType(ct)) {
			return captureMaxBody
		}
		return 0
	case jsonMode && !tuiMode:
		switch {
		case ct == "" || body.LooksLikeJSONType(ct) || body.IsGRPC(ct) || body.IsSSE(ct) || body.IsNDJSON(ct) || isMulti:
			return captureMaxBody
		case body.PrintableType(ct):
			if encoded {
				return captureMaxBody
			}
			return displayMaxBody
		}
		return 0
	}
	if encoded || body.IsSSE(ct) || body.IsNDJSON(ct) || isMulti {
		return captureMaxBody
	}
	return displayMaxBody
}

// rpcCaptureMax bounds how much of a JSON request the summary looks at.
const rpcCaptureMax = 64 << 10

// decodeBody turns captured bytes into a printable view, decoding
// Content-Encoding when possible. incomplete reports that raw is only a prefix
// of the body.
func decodeBody(h http.Header, raw, streamSample []byte, incomplete bool) bodyView {
	if len(raw) == 0 {
		return bodyView{}
	}

	ct := h.Get("Content-Type")
	if body.IsGRPC(ct) {
		return bodyView{Text: body.GRPCSummary(raw, incomplete), Truncated: incomplete}
	}

	enc := h.Get("Content-Encoding")
	compressed := len(body.SplitEncodings(enc)) > 0

	if !compressed {
		if body.IsSSE(ct) {
			src := raw
			if len(streamSample) > 0 {
				src = streamSample
			}
			st := body.DecodeSSE(src, displayMaxBody)
			return bodyView{Text: body.FormatStreamText(st), Truncated: incomplete || st.Omitted > 0}
		}
		if boundary, ok := body.MultipartBoundary(ct); ok {
			if parts, trunc := body.DecodeMultipart(raw, boundary, displayMaxBody); len(parts) > 0 {
				return bodyView{Text: body.FormatPartsText(parts), Truncated: incomplete || trunc}
			}
		}
		if looksLikeText(ct, raw, incomplete) {
			return bodyView{Text: string(raw), Truncated: incomplete}
		}
		return bodyView{Text: binaryPlaceholder(raw)}
	}

	if body.IsSSE(ct) {
		if res, err := body.Decompress(enc, raw); err == nil {
			st := body.DecodeSSE(res.Data, displayMaxBody)
			return bodyView{Text: body.FormatStreamText(st), Truncated: res.Truncated || incomplete || st.Omitted > 0}
		}
	}

	// This view is only shown, never stored, so decoding stops just past what
	// can be shown: the rest would be thrown away.
	res, err := body.DecompressLimit(enc, raw, displayMaxBody+utf8.UTFMax)
	if err == nil && isPrintableContentType(ct) {
		return bodyView{Text: string(res.Data), Truncated: res.Truncated || incomplete}
	}
	return bodyView{Text: encodedPlaceholder(enc, raw)}
}

// looksLikeText reports whether an uncompressed body should be shown as text.
// A body with no Content-Type is judged by its bytes: printed blindly, a
// binary download would fill the screen with escaped noise.
func looksLikeText(ct string, raw []byte, incomplete bool) bool {
	if !isPrintableContentType(ct) {
		return false
	}
	if ct != "" {
		return true
	}
	if incomplete {
		// The capture may have cut a multi-byte character in half.
		for i := 0; i < 3 && len(raw) > 0 && !utf8.Valid(raw); i++ {
			raw = raw[:len(raw)-1]
		}
	}
	return utf8.Valid(raw)
}

// binaryPlaceholder describes a body that is not worth printing as text.
func binaryPlaceholder(raw []byte) string {
	return fmt.Sprintf("[binary data, %d+ bytes]", len(raw))
}

// encodedPlaceholder describes a body whose Content-Encoding could not be
// decoded. Printing the still-encoded bytes would render as garbage.
func encodedPlaceholder(enc string, raw []byte) string {
	return fmt.Sprintf("[%s, %d+ bytes]", enc, len(raw))
}

// flushWriter pushes each write through to the wire immediately. A
// bufio.Writer on its own holds data until its buffer fills, so a streaming
// body would sit in the buffer until the stream ended even though the body is
// no longer being read up front.
type flushWriter struct {
	w     io.Writer
	flush func() error
}

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if err != nil {
		return n, err
	}
	if f.flush != nil {
		if err := f.flush(); err != nil {
			return n, err
		}
	}
	return n, nil
}

// copyFlushing forwards src to dst, flushing after each write so a streaming
// body reaches the client as it arrives.
func copyFlushing(dst io.Writer, src io.Reader, fl http.Flusher) error {
	target := dst
	if fl != nil {
		target = flushWriter{w: dst, flush: func() error { fl.Flush(); return nil }}
	}
	_, err := io.Copy(target, src)
	return err
}
