package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hxddh/https-traffic-inspector/v5/internal/body"
	"github.com/hxddh/https-traffic-inspector/v5/internal/exchange"
)

// A failed upstream request records the phase it failed in and the timings
// and connection it got as far as, instead of no timings or conn at all.
func TestFailureTimeline_EndToEnd(t *testing.T) {
	// A port nothing listens on: refused while connecting.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := ln.Addr().String()
	ln.Close() //nolint:errcheck

	// A server that accepts and never answers: the client gives up while
	// httpmon waits for the response head.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()

	recPath := filepath.Join(t.TempDir(), "rec.ndjson")
	useRecord(t, recPath)
	captureText(t)
	useStats(t, "")
	useRules(t, nil, nil, nil)
	c := proxyClient(t)

	if _, err := c.Get("http://" + refused + "/x"); err != nil {
		t.Fatal(err) // the proxy answers 502
	}
	quick := *c
	quick.Timeout = 300 * time.Millisecond
	quick.Get("http://" + silent.Addr().String() + "/y") //nolint:errcheck // times out by design

	drainInflight(3 * time.Second)
	byPath := map[string]*exchange.Exchange{}
	for _, e := range readRecordFile(t, recPath) {
		byPath[e.URL[strings.LastIndex(e.URL, "/"):]] = e
	}

	e := byPath["/x"]
	if e == nil || e.Error == nil || e.Error.Kind != exchange.KindRefused {
		t.Fatalf("refused exchange = %+v", e)
	}
	if e.Error.Phase != "connect" || e.Timings == nil || e.Conn == nil || e.Conn.RemoteAddr != refused {
		t.Errorf("refused: phase=%q timings=%+v conn=%+v; want connect, timings, dialled %s", e.Error.Phase, e.Timings, e.Conn, refused)
	}
	if !strings.Contains(e.SummaryLine(), "ERR refused during connect") {
		t.Errorf("summary = %q", e.SummaryLine())
	}

	e = byPath["/y"]
	if e == nil || e.Error == nil {
		t.Fatalf("silent exchange = %+v", e)
	}
	if e.Error.Phase != "wait" || e.Timings == nil || e.Timings.WaitMs < 100 {
		t.Errorf("silent: phase=%q timings=%+v; want wait with the time spent waiting", e.Error.Phase, e.Timings)
	}
}

// A response whose body breaks off is recorded as cut by the upstream, with
// what arrived and what was declared, rather than as a clean 200.
func TestResponseCut_UpstreamReset(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100000")
		w.WriteHeader(200)
		w.Write(make([]byte, 1000)) //nolint:errcheck
		w.(http.Flusher).Flush()
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.(*net.TCPConn).SetLinger(0) //nolint:errcheck
		conn.Close()                     //nolint:errcheck
	}))
	defer up.Close()

	recPath := filepath.Join(t.TempDir(), "rec.ndjson")
	useRecord(t, recPath)
	captureText(t)
	useStats(t, "")
	useRules(t, nil, nil, nil)
	resp, err := proxyClient(t).Get(up.URL + "/big")
	if err == nil {
		io.Copy(io.Discard, resp.Body) //nolint:errcheck
		resp.Body.Close()              //nolint:errcheck
	}
	drainInflight(3 * time.Second)
	recs := readRecordFile(t, recPath)
	if len(recs) != 1 || recs[0].Response == nil {
		t.Fatalf("records = %+v", recs)
	}
	cut := recs[0].Response.Cut
	if cut == nil || cut.By != "upstream" || cut.Received != 1000 || cut.Expected != 100000 {
		t.Fatalf("cut = %+v, want upstream after 1000 of 100000", cut)
	}
	if !strings.Contains(recs[0].SummaryLine(), "response cut by upstream") {
		t.Errorf("summary = %q", recs[0].SummaryLine())
	}
}

// The sampler tells a normal end, a capture that only overflowed, a stream
// that failed and a reader that closed early apart.
func TestBodySampler_EndReasons(t *testing.T) {
	run := func(r io.Reader, limit int, expect int64, readAll bool) (incomplete bool, end bodyEnd) {
		done := make(chan struct{})
		s := newBodySampler(io.NopCloser(r), limit, expect, false, func(_, _ []byte, _, inc bool, _ int64, _ time.Time, e bodyEnd) {
			incomplete, end = inc, e
			close(done)
		})
		if readAll {
			io.Copy(io.Discard, s) //nolint:errcheck
		} else {
			buf := make([]byte, 2)
			s.Read(buf) //nolint:errcheck
		}
		s.Close() //nolint:errcheck
		<-done
		return
	}
	if inc, end := run(strings.NewReader("hello"), 100, 5, true); inc || end.err != nil || end.closedEarly {
		t.Errorf("normal end: incomplete=%v end=%+v", inc, end)
	}
	if inc, end := run(strings.NewReader("hello world"), 3, -1, true); !inc || end.err != nil || end.closedEarly {
		t.Errorf("overflow only: incomplete=%v end=%+v; want incomplete but not cut", inc, end)
	}
	failing := io.MultiReader(strings.NewReader("abc"), errReader{syscall.ECONNRESET})
	if _, end := run(failing, 100, 10, true); !errors.Is(end.err, syscall.ECONNRESET) {
		t.Errorf("stream failure: end=%+v; want the read error", end)
	}
	if _, end := run(strings.NewReader("hello world"), 100, 11, false); !end.closedEarly {
		t.Errorf("closed early: end=%+v", end)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// Who cut a body: a response read error is the upstream's unless it is the
// cancellation that follows the client leaving; for request bodies the sides
// swap.
func TestBodyCut_Attribution(t *testing.T) {
	cases := []struct {
		name     string
		end      bodyEnd
		response bool
		by, kind string
	}{
		{"response reset", bodyEnd{err: syscall.ECONNRESET, expect: 10}, true, "upstream", exchange.KindReset},
		{"response client gone", bodyEnd{err: context.Canceled}, true, "client", exchange.KindCanceled},
		{"response closed early", bodyEnd{closedEarly: true}, true, "client", ""},
		{"request upload failed", bodyEnd{err: io.ErrUnexpectedEOF}, false, "client", exchange.KindReset},
		{"request not fully read", bodyEnd{closedEarly: true}, false, "upstream", ""},
	}
	for _, tc := range cases {
		c := bodyCut(bodyView{Size: 3, End: tc.end}, tc.response)
		if c == nil || c.By != tc.by || c.Kind != tc.kind || c.Received != 3 {
			t.Errorf("%s: cut = %+v, want by %s kind %q", tc.name, c, tc.by, tc.kind)
		}
	}
	if bodyCut(bodyView{Size: 3}, true) != nil {
		t.Error("a body that ended normally is not cut")
	}
}

// The failed-phase classification follows which phase's start is still set,
// or else the last phase that completed.
func TestUpstreamTrace_FailedPhase(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name string
		ut   *upstreamTrace
		want string
	}{
		{"in dns", &upstreamTrace{dnsStart: now}, "dns"},
		{"dns failed", &upstreamTrace{dnsDur: time.Millisecond}, "dns"},
		{"in connect", &upstreamTrace{tcpStart: now, dialAddr: "10.0.0.1:443"}, "connect"},
		{"connect failed", &upstreamTrace{tcpDur: time.Millisecond, dialAddr: "10.0.0.1:443"}, "connect"},
		{"in tls", &upstreamTrace{tcpDur: time.Millisecond, tlsStart: now}, "tls"},
		{"tls failed", &upstreamTrace{tcpDur: time.Millisecond, tlsDur: time.Millisecond}, "tls"},
		{"sending", &upstreamTrace{hasConn: true, gotConnAt: now}, "send"},
		{"waiting", &upstreamTrace{hasConn: true, gotConnAt: now, wroteReqAt: now}, "wait"},
		{"head cut", &upstreamTrace{hasConn: true, gotConnAt: now, wroteReqAt: now, firstByte: now}, "read"},
		{"never dialled", &upstreamTrace{}, ""},
	}
	for _, tc := range cases {
		phase, timings, _ := tc.ut.failed(now)
		if phase != tc.want {
			t.Errorf("%s: phase %q, want %q", tc.name, phase, tc.want)
		}
		if (phase == "") != (timings == nil) {
			t.Errorf("%s: timings %+v with phase %q", tc.name, timings, phase)
		}
	}
	var nilTrace *upstreamTrace
	if p, tm, c := nilTrace.failed(now); p != "" || tm != nil || c != nil {
		t.Error("a nil trace describes nothing")
	}
}

// query/MCP keep the stream summary saved at capture time when only a prefix
// of the stream's bytes was kept: re-decoding the prefix would drop the
// closing error, usage and tail.
func TestPrepareForDisplay_KeepsSavedStreamOfTruncatedBody(t *testing.T) {
	saved := &body.StreamInfo{Format: "sse", Events: 1010, Error: "TAILERRORMARK", Usage: map[string]int64{"output_tokens": 2222}}
	prefix := strings.Repeat("data: {\"x\":1}\n\n", 50)
	e := &exchange.Exchange{
		Status:  200,
		Request: exchange.Message{Headers: exchange.Headers{}},
		Response: &exchange.Message{
			Headers: exchange.Headers{"Content-Type": {"text/event-stream"}},
			Body: &body.Rendered{Size: 2 << 20, Stream: saved, Truncated: true,
				Raw: body.NewRaw([]byte(prefix), true)},
		},
	}
	prepareForDisplayWith(e, 4000, false)
	st := e.Response.Body.Stream
	if st == nil || st.Error != "TAILERRORMARK" || st.Usage["output_tokens"] != 2222 {
		t.Fatalf("stream after display = %+v, want the saved error and usage", st)
	}
}

// Review finding: WroteRequest also fires when writing the request failed.
// A failed upload must be classified as "send", not "wait".
func TestUpstreamTrace_FailedUploadIsSend(t *testing.T) {
	ctx, ut := withUpstreamTrace(context.Background())
	ct := httptrace.ContextClientTrace(ctx)
	ct.GotConn(httptrace.GotConnInfo{})
	ct.WroteRequest(httptrace.WroteRequestInfo{Err: syscall.ECONNRESET})
	if phase, _, _ := ut.failed(time.Now()); phase != "send" {
		t.Errorf("failed upload phase = %q, want send", phase)
	}
	// A complete write still moves on to waiting.
	ctx2, ut2 := withUpstreamTrace(context.Background())
	ct2 := httptrace.ContextClientTrace(ctx2)
	ct2.GotConn(httptrace.GotConnInfo{})
	ct2.WroteRequest(httptrace.WroteRequestInfo{})
	if phase, _, _ := ut2.failed(time.Now()); phase != "wait" {
		t.Errorf("after a complete write phase = %q, want wait", phase)
	}
}

// Review finding: a saved stream summary is shown within the display budget
// of the query, not the one it was captured with.
func TestPrepareForDisplay_SavedStreamRespectsBudget(t *testing.T) {
	big := strings.Repeat("A", 20000)
	saved := &body.StreamInfo{Format: "sse", Events: 3000, Error: "E", Usage: map[string]int64{"output_tokens": 9},
		Assembled: big,
		// As read back from a record: JSON objects decode as map[string]any.
		Tail: []body.StreamEvent{{Data: map[string]any{"text": big}}, {Data: big}}}
	e := &exchange.Exchange{
		Status:  200,
		Request: exchange.Message{Headers: exchange.Headers{}},
		Response: &exchange.Message{
			Headers: exchange.Headers{"Content-Type": {"text/event-stream"}},
			Body: &body.Rendered{Size: 5 << 20, Stream: saved, Truncated: true,
				Raw: body.NewRaw([]byte("data: {}\n\n"), true)},
		},
	}
	prepareForDisplayWith(e, 600, false)
	st := e.Response.Body.Stream
	if st.Error != "E" || st.Usage["output_tokens"] != 9 || len(st.Tail) != 2 {
		t.Fatalf("lost saved metadata: %+v", st)
	}
	if len(st.Assembled) > 700 {
		t.Errorf("assembled text is %d bytes, want it within the 600-byte budget", len(st.Assembled))
	}
	for i, ev := range st.Tail {
		b, _ := json.Marshal(ev.Data)
		if len(b) > 400 {
			t.Errorf("tail event %d is %d bytes after budgeting: %.80s…", i, len(b), b)
		}
	}
	if saved.Assembled != big {
		t.Error("budgeting must not modify the saved summary")
	}
}
