package exchange

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hxddh/https-traffic-inspector/v5/internal/body"
)

func TestExtractTrace(t *testing.T) {
	for _, tc := range []struct {
		req, resp http.Header
		want      TraceMeta
	}{
		{http.Header{"Traceparent": {"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}}, http.Header{"X-Request-Id": {"r1"}},
			TraceMeta{"4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7", "r1"}},
		{http.Header{"B3": {"80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-1"}}, nil, TraceMeta{TraceID: "80f198ee56343ba864fe8b2a57d3eff7", SpanID: "e457b5a2e4d86bd1"}},
		{http.Header{"X-B3-Traceid": {"abc"}, "X-B3-Spanid": {"def"}}, nil, TraceMeta{TraceID: "abc", SpanID: "def"}},
		{nil, http.Header{"X-Amzn-Trace-Id": {"Self=1-2;Root=1-67891233-abcdef012345678912345678"}}, TraceMeta{TraceID: "1-67891233-abcdef012345678912345678"}},
		{http.Header{"X-Request-Id": {"mine"}}, http.Header{"Cf-Ray": {"ray"}}, TraceMeta{RequestID: "ray"}},
	} {
		got := ExtractTrace(tc.req, tc.resp)
		if got == nil || *got != tc.want {
			t.Errorf("%v %v: %+v, want %+v", tc.req, tc.resp, got, tc.want)
		}
	}
	if got := ExtractTrace(http.Header{"Traceparent": {"junk"}}, nil); got != nil {
		t.Errorf("junk: %+v", got)
	}
}

func TestCachePolicy(t *testing.T) {
	for _, tc := range []struct{ control, etag, expires, vary, want string }{
		{"no-store", "x", "", "", "not cacheable: no-store"},
		{"public, max-age=3600", "", "", "", "fresh for 1h0m0s"},
		{"private, max-age=60", "", "", "", "fresh for 1m0s; browser only (private)"},
		{"no-cache", "x", "", "", "stored, but revalidated on every use (no-cache)"},
		{"no-cache", "", "", "", "refetched every time: no validator to revalidate with (no-cache)"},
		{"max-age=0", "x", "", "", "stored, but revalidated on every use (max-age=0)"},
		{"max-age=60", "x", "", "*", "not reusable: Vary: *"},
		{"", "", "Thu, 01 Jan 1970 00:00:00 GMT", "", "refetched every time: no validator to revalidate with (Expires has passed)"},
		{"", "", "0", "", "refetched every time: no validator to revalidate with (Expires is not a date)"},
	} {
		h := http.Header{"Date": {"Wed, 30 Dec 2026 00:00:00 GMT"}}
		for k, v := range map[string]string{"Cache-Control": tc.control, "Etag": tc.etag, "Expires": tc.expires, "Vary": tc.vary} {
			if v != "" {
				h.Set(k, v)
			}
		}
		if p := cachePolicy("GET", 200, nil, h); p == nil || p.Verdict != tc.want {
			t.Errorf("%+v: %+v", tc, p)
		}
	}
	if p := cachePolicy("POST", 200, nil, http.Header{"Cache-Control": {"no-store"}}); p != nil {
		t.Errorf("POST: %+v", p)
	}
	if p := cachePolicy("GET", 200, nil, http.Header{}); p != nil {
		t.Errorf("nothing to say: %+v", p)
	}
}

func TestCookieProblems(t *testing.T) {
	for in, want := range map[string]string{
		"a=1; Path=/":                                    "",
		"a=1; SameSite=None":                             "SameSite=None requires Secure",
		"a=1; SameSite=None; Secure":                     "",
		"__Secure-a=1":                                   "requires Secure",
		"__Host-a=1; Secure; Path=/":                     "",
		"__Host-a=1; Secure; Path=/; Domain=example.com": "no Domain",
		"a=1; Domain=.example.com":                       "",
		"a=1; Domain=other.com":                          "does not cover",
		"a=1; Domain=ample.com":                          "does not cover",
	} {
		c := cookies("https://api.example.com/", http.Header{"Set-Cookie": {in}})
		if len(c) != 1 || (want == "") != (c[0].Problem == "") || !strings.Contains(c[0].Problem, want) {
			t.Errorf("%s: %+v, want %q", in, c, want)
		}
	}
	if c := cookies("http://example.com/", http.Header{"Set-Cookie": {"a=1; Secure"}}); c[0].Problem == "" {
		t.Error("Secure over http is fine?")
	}
	if c := cookies("http://localhost:3000/", http.Header{"Set-Cookie": {"a=1; Secure"}}); c[0].Problem != "" {
		t.Errorf("localhost: %s", c[0].Problem)
	}
}

func at(ms int) string {
	return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(ms) * time.Millisecond).Format(time.RFC3339Nano)
}

// Requests made in parallel were called retries of each other.
func TestParallelFailuresAreNotRetries(t *testing.T) {
	ct := NewCausalTracker()
	mk := func(id, startMs int, dur float64, status int) *Exchange {
		e := &Exchange{ID: id, Kind: "http", Time: at(startMs), Method: "GET", URL: "https://a.test/x", Status: status, DurationMs: dur, Response: &Message{}}
		ct.Observe(e, false, "")
		return e
	}
	mk(1, 0, 100, 503)
	if e := mk(2, 10, 100, 503); e.Cause != nil {
		t.Errorf("sent while #1 was in progress: %+v", e.Cause)
	}
	if e := mk(3, 150, 10, 200); e.Cause == nil || e.Cause.RetryOf != 1 || e.Cause.Attempt != 2 {
		t.Errorf("sent after both failed: %+v", e.Cause)
	}
}

func TestCausalTrackerStaysBounded(t *testing.T) {
	ct := NewCausalTracker()
	for i := range 3 * maxTracked {
		ct.Observe(&Exchange{ID: i, Kind: "http", Time: at(i), Method: "GET", URL: fmt.Sprintf("https://h%d.test/", i), Status: 503, Conn: &ConnInfo{}}, false, "")
		ct.Observe(&Exchange{ID: i, Kind: "http", Time: at(i), Method: "GET", URL: fmt.Sprintf("https://r%d.test/", i), Status: 302, Conn: &ConnInfo{}}, false, fmt.Sprintf("/to/%d", i))
	}
	for name, n := range map[string]int{"redirects": len(ct.redirects), "retries": len(ct.retries), "conns": len(ct.conns)} {
		if n > maxTracked+1 {
			t.Errorf("%d %s kept", n, name)
		}
	}
}

func TestDiagnoseEndpoints(t *testing.T) {
	var list []*Exchange
	add := func(e *Exchange) {
		e.ID, e.Kind = len(list)+1, "http"
		e.Identify()
		list = append(list, e)
	}
	for i := range 10 {
		add(&Exchange{Time: at(i * 5), Method: "GET", URL: fmt.Sprintf("https://a.test/orders/%d", i), Status: 200, DurationMs: float64(10 * (i + 1)), Response: &Message{Body: &body.Rendered{Size: 100}}})
	}
	for range 2 {
		add(&Exchange{Time: at(1000), Method: "GET", URL: "https://a.test/me", Status: 500, DurationMs: 1, Response: &Message{}})
	}
	add(&Exchange{Time: at(2000), Method: "POST", URL: "https://llm.test/v1", Status: 200, DurationMs: 5,
		Response: &Message{Body: &body.Rendered{Size: 10, LLM: &body.LLMInfo{Model: "m", Usage: map[string]int64{"input_tokens": 3}}}}})
	d := Diagnose(list)
	if len(d.Endpoints) != 3 {
		t.Fatalf("%+v", d.Endpoints)
	}
	o := d.Endpoints[0]
	if o.Endpoint != "GET a.test/orders/{id}" || o.Count != 10 || o.P50Ms != 50 || o.P95Ms != 100 || o.Bytes != 1000 || o.Repeats != 0 {
		t.Errorf("orders: %+v", o)
	}
	for _, e := range d.Endpoints[1:] {
		if e.Endpoint == "GET a.test/me" && (e.Errors != 2 || e.Repeats != 1) {
			t.Errorf("me: %+v", e)
		}
	}
	if d.MaxConcurrency < 5 || d.MaxConcurrency > 10 {
		t.Errorf("concurrency %d", d.MaxConcurrency)
	}
	if len(d.Models) != 1 || d.Models[0].Calls != 1 || d.Models[0].Usage["input_tokens"] != 3 {
		t.Errorf("models %+v", d.Models)
	}
	for _, want := range []string{"Endpoints by total time", "10× GET a.test/orders/{id}", "1 identical repeat", "m: 1 call(s), 3 input tokens"} {
		if !strings.Contains(d.String(), want) {
			t.Errorf("%q not in\n%s", want, d.String())
		}
	}
}

func TestMaxOverlap_BackToBackIsOne(t *testing.T) {
	base := time.Now().Truncate(time.Millisecond)
	s := []span{{base, base.Add(10*time.Millisecond + 400*time.Microsecond)}, {base.Add(10 * time.Millisecond), base.Add(20 * time.Millisecond)}}
	if n := maxOverlap(s); n != 1 {
		t.Errorf("%d", n)
	}
}

func TestStatusMatcherCut(t *testing.T) {
	m, err := ParseFailOn("cut")
	if err != nil {
		t.Fatal(err)
	}
	broken := &Exchange{Status: 200, Response: &Message{Cut: &BodyCut{By: "upstream", Kind: KindReset}}}
	closed := &Exchange{Status: 200, Response: &Message{Cut: &BodyCut{By: "client"}}}
	if !m.Match(broken) || m.Match(closed) || m.Match(&Exchange{Status: 200}) {
		t.Errorf("broken %v, client closed %v", m.Match(broken), m.Match(closed))
	}
}
