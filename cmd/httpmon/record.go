package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hxddh/https-traffic-inspector/v5/internal/body"
	"github.com/hxddh/https-traffic-inspector/v5/internal/exchange"
	"github.com/hxddh/https-traffic-inspector/v5/internal/session"
	"github.com/hxddh/https-traffic-inspector/v5/internal/store"
	"github.com/hxddh/https-traffic-inspector/v5/internal/textsafe"
)

// ---- exchange records ----
//
// One shape serves both --format json and sessions: an exchange.Exchange,
// request and response together. The JSON output carries bodies rendered for
// reading -- a JSON value, text, decoded gRPC -- cut to --max-body; a record
// carries the same plus each body's raw bytes, which replay needs.

// recordSession identifies this run's records in a file appended to by
// several runs.
var recordSession = newSessionID()

func newSessionID() string {
	var b [4]byte
	rand.Read(b[:]) //nolint:errcheck // never fails
	return time.Now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:])
}

func millis(d time.Duration) float64 {
	return math.Round(float64(d)/float64(time.Microsecond)) / 1000
}

// buildExchange turns a completed exchange into its record. forRecord selects
// the session form: masked only under --redact, and with raw bytes; otherwise
// it is the displayed form, masked unless --show-secrets.
func buildExchange(id int, r capturedRequest, rs capturedResponse, forRecord bool) *exchange.Exchange {
	headers, url := displayHeaders, displayURL
	if forRecord {
		headers, url = captureHeaders, captureURL
	}
	e := &exchange.Exchange{
		V:          exchange.Version,
		Session:    recordSession,
		ID:         id,
		Time:       exchange.FormatTime(r.facts.startTime),
		Kind:       "http",
		Method:     r.facts.method,
		URL:        url(r.facts.rawURL),
		DurationMs: millis(rs.facts.totalDuration()),
		Request: exchange.Message{
			Proto:   r.facts.proto,
			Headers: exchange.FromHTTP(headers(r.facts.headers)),
		},
		Client:   r.facts.client,
		Redacted: forRecord && redactCaptures,
		Rule:     ruleLabel(id),
	}
	e.Request.Body, _ = renderBody(r.facts.headers, r.body, forRecord)
	setFlow(e.Request.Body, r.body, false)
	e.Request.Cut = bodyCut(r.body, false)
	if rs.err != nil {
		e.Error = rs.err
		e.Conn = rs.failConn
		e.Timings = rs.failTimings
		e.Meta = exchange.ExtractMeta(r.facts.method, r.facts.rawURL, r.facts.headers, nil, 0, r.facts.startTime, e.Request.Body)
		return e
	}

	f := rs.facts
	e.Status = f.status
	e.StatusText = statusText(f.statusText)
	switch {
	case !f.upgraded:
		e.Timings, e.Conn = f.trace.finish(r.facts.startTime, f.duration, f.totalDuration(), f.tlsState)
	case f.trace != nil:
		// The handshake's phases; duration_ms covers the whole connection.
		e.Timings, e.Conn = f.trace.finish(r.facts.startTime, f.headDur, f.headDur, f.tlsState)
	}
	e.Informational = f.trace.interims(r.facts.startTime, headers)
	resp := &exchange.Message{
		Proto:   f.proto,
		Headers: exchange.FromHTTP(headers(f.headers)),
	}
	if len(f.trailers) > 0 {
		resp.Trailers = exchange.FromHTTP(headers(f.trailers))
	}
	var hint string
	resp.Body, hint = renderBody(f.headers, rs.body, forRecord)
	resp.Cut = bodyCut(rs.body, true)
	setFlow(resp.Body, rs.body, true)
	if resp.Body != nil && resp.Body.Stream != nil && !rs.body.FirstByteAt.IsZero() && !r.facts.startTime.IsZero() {
		ttft := millis(rs.body.FirstByteAt.Sub(r.facts.startTime))
		if ttft >= 0 {
			resp.Body.Stream.TTFTMs = ttft
		}
	}
	if f.status >= 400 {
		e.Hint = hint
	} else if f.status >= 200 && f.status < 300 && resp.Body != nil && resp.Body.SoftErrorKind != "" {
		e.AppError = &exchange.Error{Kind: resp.Body.SoftErrorKind, Message: resp.Body.SoftErrorHint}
	}
	e.Meta = exchange.ExtractMeta(r.facts.method, r.facts.rawURL, r.facts.headers, f.headers, f.status, r.facts.startTime, e.Request.Body)
	e.Response = resp

	if body.IsGRPC(f.headers.Get("Content-Type")) {
		if code := body.GRPCStatus(f.headers, f.trailers); code != "" {
			n, _ := strconv.Atoi(code)
			msg := f.trailers.Get("Grpc-Message")
			if msg == "" {
				msg = f.headers.Get("Grpc-Message")
			}
			e.GRPC = &exchange.GRPCStatus{Code: n, Name: body.GRPCCodeName(n), Message: msg}
		}
	}

	if f.upgraded {
		e.Kind = "websocket"
		e.WebSocket = &exchange.WebSocket{Messages: []exchange.WSMessage{}, Dropped: rs.wsDropped}
		for _, m := range rs.ws {
			e.WebSocket.Messages = append(e.WebSocket.Messages, wsRecord(m, forRecord))
		}
	}
	return e
}

// flowMin is how long a body's transfer, or a pause in it, must last to be
// described.
const flowMin = 100 * time.Millisecond

// setFlow adds how a body arrived to its rendering r.
func setFlow(r *body.Rendered, v bodyView, response bool) {
	fl := v.Flow
	if r == nil || (fl.elapsed < flowMin && fl.gap < flowMin) {
		return
	}
	f := &body.Flow{}
	if s := fl.elapsed.Seconds(); s > 0 {
		f.BytesPerSec = math.Round(float64(v.Size) / s)
	}
	if fl.gap >= flowMin {
		f.MaxGapMs, f.GapAt = millis(fl.gap), fl.gapAt
		f.GapBy = "client"
		if response != fl.byReader {
			f.GapBy = "upstream"
		}
		if r.Stream != nil && r.Stream.Format == "sse" && r.ContentEncoding == "" && fl.gapAt <= int64(len(v.Raw)) {
			seen := bytes.ReplaceAll(v.Raw[:fl.gapAt], []byte("\r\n"), []byte("\n"))
			f.GapEvent = bytes.Count(seen, []byte("\n\n"))
		}
	}
	r.Flow = f
	if st := r.Stream; st != nil && !v.FirstByteAt.IsZero() {
		if d := fl.lastByte.Sub(v.FirstByteAt); d >= flowMin && st.Usage["output_tokens"] > 0 {
			st.TokensPerSec = math.Round(float64(st.Usage["output_tokens"])/d.Seconds()*10) / 10
		}
	}
}

// statusText strips the code from "404 Not Found".
func statusText(s string) string {
	if len(s) > 4 && s[3] == ' ' {
		return s[4:]
	}
	return s
}

// renderBody renders a captured body; a record also keeps the raw bytes.
func renderBody(h http.Header, v bodyView, forRecord bool) (*body.Rendered, string) {
	sample := v.Raw
	if len(v.StreamSample) > 0 {
		sample = v.StreamSample
	}
	r, hint := body.Render(h, sample, v.RawTruncated, v.Size, displayMaxBody)
	if r != nil && forRecord {
		r.Raw = body.NewRaw(v.Raw, v.RawTruncated)
	}
	return r, hint
}

func wsRecord(m wsMessage, forRecord bool) exchange.WSMessage {
	rm := exchange.WSMessage{
		From: m.sender(), Time: exchange.FormatTime(m.at), Type: m.typeName(), Size: m.size,
		Compressed: m.compressed, Truncated: m.truncated,
		CloseCode: m.closeCode, CloseReason: m.closeReason,
	}
	if m.opcode == wsClose || len(m.data) == 0 {
		return rm
	}
	data := m.data
	if !forRecord && len(data) > displayMaxBody {
		if utf8.Valid(data) {
			clipped, cut := textsafe.ClipUTF8(string(data), displayMaxBody)
			data, rm.Truncated = []byte(clipped), cut
		} else {
			data, rm.Truncated = data[:displayMaxBody], true
		}
	}
	if utf8.Valid(data) {
		s := string(data)
		rm.Text = &s
	} else {
		rm.Base64 = base64.StdEncoding.EncodeToString(data)
	}
	return rm
}

// ---- sessions ----

var (
	recordFile    *os.File
	recordEncoder *json.Encoder
	// recordMu serialises writes: exchanges complete concurrently, and a
	// json.Encoder is not safe for concurrent use, so unguarded writes could
	// interleave two records on one line.
	recordMu sync.Mutex
)

// openRecordFile opens (or creates) the NDJSON recording file.
func openRecordFile(path string) error {
	// 0600: recordings carry whole request headers, including Authorization
	// values and cookies, so they must not be world-readable.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	recordFile = f
	recordEncoder = json.NewEncoder(f)
	recordEncoder.SetEscapeHTML(false)
	return nil
}

// recordWriter is the running session, when there is one.
var recordWriter *store.Writer

// writeRecord appends one completed exchange to the session.
func writeRecord(e *exchange.Exchange) {
	recordMu.Lock()
	defer recordMu.Unlock()
	switch {
	case recordWriter != nil:
		if err := recordWriter.Write(e); err != nil {
			noticef("session: %v", err)
		}
		if recordWriter.Dropped != sessionMeta.Dropped {
			sessionMeta.Dropped = recordWriter.Dropped
			session.WriteJSON(sessionPath, session.MetaFile, sessionMeta) //nolint:errcheck
		}
	case recordEncoder != nil:
		recordEncoder.Encode(e) //nolint:errcheck
	}
}

// ---- run statistics ----

// stats feeds the end-of-run digest, causal insights and --fail-on.
type stats struct {
	mu     sync.Mutex
	digest exchange.Digest
	failOn *exchange.FailOn
	causal *exchange.CausalTracker
}

var runStats = &stats{causal: exchange.NewCausalTracker()}

func (s *stats) add(e *exchange.Exchange) {
	s.observeAndAdd(e, false, "")
}

func (s *stats) observeAndAdd(e *exchange.Exchange, hasAuth bool, location string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.causal == nil {
		s.causal = exchange.NewCausalTracker()
	}
	s.causal.Observe(e, hasAuth, location)
	s.digest.Add(e)
	if s.failOn.Match(e) {
		s.digest.Matched = append(s.digest.Matched, e.ID)
	}
}

// final returns the digest for the end of the run, given the exchanges
// still unfinished.
func (s *stats) final(pending []exchange.Pending) *exchange.Digest {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.digest
	d.Matched = append([]int(nil), d.Matched...)
	d.Incomplete = len(pending)
	if s.failOn.MatchIncomplete() {
		for _, p := range pending {
			d.Matched = append(d.Matched, p.ID)
		}
	}
	if s.causal != nil {
		d.Insights = s.causal.Insights()
	}
	if d.ByClass == nil {
		d.ByClass = map[string]int{}
	}
	return &d
}

// bodyCut describes a body that stopped short, attributing it to the side
// that ended it. For a response, a read error is the upstream's doing unless
// it is the cancellation that follows the client hanging up; a reader that
// closed early is the client. For a request body it is the other way round:
// a read error comes from the client's upload, an early close from the
// upstream (one that answered before reading the whole request).
func bodyCut(v bodyView, response bool) *exchange.BodyCut {
	end := v.End
	if end.err == nil && !end.closedEarly {
		return nil
	}
	c := &exchange.BodyCut{Received: v.Size}
	if end.expect > 0 {
		c.Expected = end.expect
	}
	upstream, client := "upstream", "client"
	if !response {
		upstream, client = client, upstream
	}
	switch {
	case errors.Is(end.err, http.ErrBodyReadAfterClose):
		// The reader closed it, and was still reading when it did.
		c.By = client
	case end.err == nil:
		c.By = client
	case errors.Is(end.err, context.Canceled):
		c.By, c.Kind = "client", exchange.KindCanceled
	default:
		c.By, c.Kind, c.Message = upstream, exchange.Classify(end.err), textsafe.Line(end.err.Error())
	}
	return c
}
