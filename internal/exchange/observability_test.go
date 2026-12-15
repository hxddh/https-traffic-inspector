package exchange

import (
	"math"
	"strings"
	"testing"
)

func TestParseServerTiming(t *testing.T) {
	got := ParseServerTiming([]string{
		`db;dur=87, app;dur=30.5;desc="render, layout"`,
		`cache;desc=hit`, ` ;dur=1`, `bad;dur=abc`, `total;dur=120;foo=bar`,
	})
	if len(got) != 5 {
		t.Fatalf("got %d metrics: %+v", len(got), got)
	}
	ms := func(p *float64) float64 {
		if p == nil {
			return -1
		}
		return *p
	}
	checks := []struct {
		name, desc string
		dur        float64
	}{{"db", "", 87}, {"app", "render, layout", 30.5}, {"cache", "hit", -1}, {"bad", "", -1}, {"total", "", 120}}
	for i, c := range checks {
		if got[i].Name != c.name || got[i].Desc != c.desc || ms(got[i].DurMs) != c.dur {
			t.Errorf("metric %d = %+v (dur %v), want %+v", i, got[i], ms(got[i].DurMs), c)
		}
	}
	var many []string
	for range maxServerTimings + 4 {
		many = append(many, "m;dur=1")
	}
	if n := len(ParseServerTiming(many)); n != maxServerTimings {
		t.Errorf("kept %d metrics, want the cap %d", n, maxServerTimings)
	}
	if ParseServerTiming(nil) != nil {
		t.Error("no header, no metrics")
	}
}

// HAR: connect includes the TLS handshake, the phases add up to the entry's
// time through "blocked", and TLS, failure phase and body cuts are exported.
func TestToHAR_TimingsTLSAndCut(t *testing.T) {
	e := &Exchange{
		Time: "2026-12-15T10:00:00.000Z", Method: "GET", URL: "https://h.test/", Status: 200, DurationMs: 150,
		Timings: &Timings{DNSMs: 2, TCPMs: 3, TLSMs: 10, SendMs: 1, WaitMs: 100, RecvMs: 4},
		Conn:    &ConnInfo{RemoteAddr: "10.0.0.1:443", TLSVersion: "TLS 1.3", ALPN: "h2", CertSubject: "h.test", CertSANs: []string{"h.test"}},
		Request: Message{Headers: Headers{}},
		Response: &Message{Headers: Headers{},
			Cut: &BodyCut{By: "upstream", Kind: KindReset, Received: 10, Expected: 100}},
	}
	h := ToHAR(e)
	if h.Timings.Connect != 13 || h.Timings.SSL != 10 {
		t.Errorf("connect %v ssl %v, want connect to include ssl (13, 10)", h.Timings.Connect, h.Timings.SSL)
	}
	sum := h.Timings.Blocked + h.Timings.DNS + h.Timings.Connect + h.Timings.Send + h.Timings.Wait + h.Timings.Receive
	if math.Abs(sum-h.Time) > 0.001 {
		t.Errorf("phases sum to %v, entry time %v", sum, h.Time)
	}
	if h.TLS == nil || h.TLS.Protocol != "TLS 1.3" || h.TLS.Subject != "h.test" {
		t.Errorf("_tls = %+v", h.TLS)
	}
	if h.Response.Cut == nil || h.Response.Cut.By != "upstream" {
		t.Errorf("_cut = %+v", h.Response.Cut)
	}

	failed := &Exchange{Time: e.Time, Method: "GET", URL: e.URL, DurationMs: 5,
		Request: Message{Headers: Headers{}},
		Error:   &Error{Kind: KindRefused, Message: "connection refused", Phase: "connect"}}
	if got := ToHAR(failed).Response.Error; got != "refused during connect: connection refused" {
		t.Errorf("_error = %q", got)
	}
}

func TestSummaryLine_FailurePhaseAndCut(t *testing.T) {
	e := &Exchange{ID: 1, Method: "GET", URL: "https://h.test/x", DurationMs: 4000,
		Error: &Error{Kind: KindCanceled, Phase: "tls"}}
	if s := e.SummaryLine(); !strings.Contains(s, "ERR canceled during tls") {
		t.Errorf("summary = %q", s)
	}
	e.Error = &Error{Kind: KindDNS, Phase: "dns"}
	if s := e.SummaryLine(); strings.Contains(s, "during") {
		t.Errorf("a dns failure need not repeat its phase: %q", s)
	}
	ok := &Exchange{ID: 2, Method: "GET", URL: "https://h.test/big", Status: 200, DurationMs: 10,
		Response: &Message{Cut: &BodyCut{By: "upstream", Kind: KindReset, Received: 1000, Expected: 100000}}}
	if s := ok.SummaryLine(); !strings.Contains(s, "[response cut by upstream (reset) after 1000 B of 97 KB]") {
		t.Errorf("summary = %q", s)
	}
}

// Diagnose lists bodies broken off by an error, but not ones a client simply
// stopped reading.
func TestDiagnose_CutBodies(t *testing.T) {
	list := []*Exchange{
		{ID: 1, Method: "GET", URL: "https://h.test/a", Status: 200,
			Response: &Message{Cut: &BodyCut{By: "upstream", Kind: KindReset, Received: 1, Expected: 9}}},
		{ID: 2, Method: "GET", URL: "https://h.test/b", Status: 200,
			Response: &Message{Cut: &BodyCut{By: "client", Kind: KindCanceled, Received: 1}}},
		{ID: 3, Method: "GET", URL: "https://h.test/c", Status: 200, Response: &Message{}},
	}
	d := Diagnose(list)
	if len(d.CutBodies) != 1 || !strings.HasPrefix(d.CutBodies[0], "#1 ") {
		t.Fatalf("cut bodies = %v", d.CutBodies)
	}
	if !strings.Contains(d.String(), "Bodies cut short:") {
		t.Errorf("report lacks the section:\n%s", d.String())
	}
}
