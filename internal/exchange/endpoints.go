package exchange

import (
	"crypto/sha256"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/hxddh/https-traffic-inspector/v5/internal/body"
)

// EndpointStats sums up the requests to one endpoint: a method and URL with
// the ids in its path left out, or an operation of an RPC or GraphQL API.
type EndpointStats struct {
	Endpoint string `json:"endpoint"`
	Count    int    `json:"count"`
	// Errors counts failures, statuses of 400 and up, and protocol errors.
	Errors  int     `json:"errors,omitempty"`
	P50Ms   float64 `json:"p50_ms"`
	P95Ms   float64 `json:"p95_ms"`
	TotalMs float64 `json:"total_ms"`
	BytesUp int64   `json:"bytes_up,omitempty"`
	Bytes   int64   `json:"bytes_down,omitempty"`
	// Repeats counts requests identical to an earlier one: same method, URL
	// and body.
	Repeats int `json:"repeats,omitempty"`
}

// ModelStats sums up the calls to one language model.
type ModelStats struct {
	Model string           `json:"model"`
	Calls int              `json:"calls"`
	Usage map[string]int64 `json:"usage,omitempty"`
}

const maxEndpoints = 20

type endpointAcc struct {
	EndpointStats
	durs []float64
}

// span is when an exchange was in progress.
type span struct{ start, end time.Time }

type endpointTally struct {
	by     map[string]*endpointAcc
	seen   map[[32]byte]bool
	models map[string]*ModelStats
	spans  []span
}

func newEndpointTally() *endpointTally {
	return &endpointTally{by: map[string]*endpointAcc{}, seen: map[[32]byte]bool{}, models: map[string]*ModelStats{}}
}

// Identify notes what makes e's request the same as another: its method, URL
// and body. It is for Diagnose, and must be called while e still has its raw
// bytes and unmasked URL.
func (e *Exchange) Identify() {
	h := sha256.New()
	h.Write([]byte(e.Method + "\n" + e.URL + "\n")) //nolint:errcheck
	if b := e.Request.Body; b != nil && b.Size > 0 {
		if b.Raw == nil || b.Raw.Truncated {
			return
		}
		raw, err := b.Raw.Bytes()
		if err != nil {
			return
		}
		h.Write(raw) //nolint:errcheck
	}
	h.Sum(e.identity[:0])
}

func endpointOf(e *Exchange) string {
	name := e.URL
	if tpl, ok := pathTemplate(e.URL); ok {
		name = tpl
	} else if u, err := url.Parse(e.URL); err == nil && u.Host != "" {
		name = u.Host + u.Path
	}
	name = e.Method + " " + name
	if m := e.Meta; m != nil {
		switch {
		case m.RPCMethod != "":
			name += " (" + m.RPCMethod + ")"
		case m.GraphQLOp != "":
			name += " (" + m.GraphQLOp + ")"
		}
	}
	return name
}

func (t *endpointTally) add(e *Exchange) {
	if e.Tunnel != nil || e.WebSocket != nil {
		return
	}
	k := endpointOf(e)
	a := t.by[k]
	if a == nil {
		a = &endpointAcc{EndpointStats: EndpointStats{Endpoint: k}}
		t.by[k] = a
	}
	a.Count++
	a.TotalMs += e.DurationMs
	a.durs = append(a.durs, e.DurationMs)
	if e.Error != nil || e.Status >= 400 || e.AppError != nil || (e.GRPC != nil && e.GRPC.Code != 0) {
		a.Errors++
	}
	if b := e.Request.Body; b != nil {
		a.BytesUp += b.Size
	}
	if e.identity != ([32]byte{}) {
		if t.seen[e.identity] {
			a.Repeats++
		}
		t.seen[e.identity] = true
	}
	if e.Response != nil && e.Response.Body != nil {
		a.Bytes += e.Response.Body.Size
		t.addModel(e.Response.Body)
	}
	if at, ok := parseTime(e.Time); ok {
		t.spans = append(t.spans, span{at, at.Add(time.Duration(e.DurationMs * float64(time.Millisecond)))})
	}
}

func (t *endpointTally) addModel(b *body.Rendered) {
	model, usage := "", map[string]int64(nil)
	switch {
	case b.Stream != nil:
		model, usage = b.Stream.Model, b.Stream.Usage
	case b.LLM != nil:
		model, usage = b.LLM.Model, b.LLM.Usage
	}
	if model == "" {
		return
	}
	m := t.models[model]
	if m == nil {
		m = &ModelStats{Model: model, Usage: map[string]int64{}}
		t.models[model] = m
	}
	m.Calls++
	for k, n := range usage {
		m.Usage[k] += n
	}
}

// result lists the endpoints by the time spent on them, longest first.
func (t *endpointTally) result() (eps []EndpointStats, omitted int, models []ModelStats, concurrency int) {
	for _, a := range t.by {
		sort.Float64s(a.durs)
		a.P50Ms, a.P95Ms = percentile(a.durs, 0.50), percentile(a.durs, 0.95)
		a.TotalMs = math.Round(a.TotalMs*1000) / 1000
		eps = append(eps, a.EndpointStats)
	}
	sort.Slice(eps, func(i, j int) bool {
		if eps[i].TotalMs != eps[j].TotalMs {
			return eps[i].TotalMs > eps[j].TotalMs
		}
		return eps[i].Endpoint < eps[j].Endpoint
	})
	if len(eps) > maxEndpoints {
		omitted = len(eps) - maxEndpoints
		eps = eps[:maxEndpoints]
	}
	for _, m := range t.models {
		models = append(models, *m)
	}
	sort.Slice(models, func(i, j int) bool { return models[i].Model < models[j].Model })
	return eps, omitted, models, maxOverlap(t.spans)
}

// percentile is the nearest-rank percentile p of sorted.
func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[max(int(math.Ceil(p*float64(len(sorted))))-1, 0)]
}

// maxOverlap is the most spans in progress at one time.
func maxOverlap(spans []span) int {
	type edge struct {
		at time.Time
		d  int
	}
	var edges []edge
	for _, s := range spans {
		// Start times are whole milliseconds, so back-to-back requests can
		// seem to overlap by less than that.
		if end := s.end.Add(-startResolution); end.After(s.start) {
			edges = append(edges, edge{s.start, 1}, edge{end, -1})
		}
	}
	sort.Slice(edges, func(i, j int) bool {
		if !edges[i].at.Equal(edges[j].at) {
			return edges[i].at.Before(edges[j].at)
		}
		return edges[i].d < edges[j].d
	})
	n, most := 0, 0
	for _, e := range edges {
		n += e.d
		most = max(most, n)
	}
	return max(most, min(len(spans), 1))
}

func (s EndpointStats) String() string {
	line := fmt.Sprintf("%d× %s — p50 %s, p95 %s", s.Count, s.Endpoint, formatMs(s.P50Ms), formatMs(s.P95Ms))
	if s.Bytes > 0 {
		line += ", " + formatSize(s.Bytes)
	}
	if s.Errors > 0 {
		line += fmt.Sprintf(", %d failed", s.Errors)
	}
	if s.Repeats > 0 {
		line += fmt.Sprintf(", %d identical repeat(s)", s.Repeats)
	}
	return line
}

func (m ModelStats) String() string {
	line := fmt.Sprintf("%s: %d call(s)", m.Model, m.Calls)
	keys := make([]string, 0, len(m.Usage))
	for k := range m.Usage {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		line += fmt.Sprintf(", %d %s", m.Usage[k], strings.ReplaceAll(strings.TrimSuffix(k, "_tokens"), "_", " "))
	}
	if len(keys) > 0 {
		line += " tokens"
	}
	return line
}
