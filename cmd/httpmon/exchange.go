package main

import (
	"sync"
	"time"

	"github.com/hxddh/https-traffic-inspector/v5/internal/exchange"
)

// capturedRequest and capturedResponse are the two halves of an exchange as
// sessions need them, each available once its body has finished.
type capturedRequest struct {
	facts requestFacts
	body  bodyView
}

type capturedResponse struct {
	facts responseFacts
	body  bodyView
	// err is set when the exchange failed and facts holds only the duration.
	err *exchange.Error
	// failConn describes the certificate chain the server presented when the
	// exchange failed because that chain did not verify.
	failConn *exchange.ConnInfo
	// failTimings are the phases a failed exchange got through, the last
	// counted up to the failure.
	failTimings *exchange.Timings
	// ws holds the messages of an upgraded WebSocket connection, and
	// wsDropped how many more were not kept.
	ws        []wsMessage
	wsDropped int
}

// exchangeJoiner pairs the two halves of each exchange by request ID.
//
// Either half may finish first. A server can answer before it has read the
// whole upload -- a 413, an auth failure, a bidirectional stream -- so the
// response body can end while the request body is still streaming. Assuming
// the request always came first silently dropped such exchanges.
type exchangeJoiner struct {
	mu    sync.Mutex
	reqs  map[int]capturedRequest
	resps map[int]capturedResponse
	// dropped holds IDs abandoned before their request half arrived, so that
	// a late arrival is discarded rather than parked forever.
	dropped map[int]struct{}
}

func newExchangeJoiner() *exchangeJoiner {
	return &exchangeJoiner{
		reqs:    make(map[int]capturedRequest),
		resps:   make(map[int]capturedResponse),
		dropped: make(map[int]struct{}),
	}
}

// captures joins exchanges for sessions.
var captures = newExchangeJoiner()

func (j *exchangeJoiner) addRequest(id int, r capturedRequest) {
	j.mu.Lock()
	if _, ok := j.dropped[id]; ok {
		delete(j.dropped, id)
		j.mu.Unlock()
		return
	}
	rs, ok := j.resps[id]
	if !ok {
		j.reqs[id] = r
		j.mu.Unlock()
		return
	}
	delete(j.resps, id)
	j.mu.Unlock()
	completeExchange(id, r, rs)
}

func (j *exchangeJoiner) addResponse(id int, rs capturedResponse) {
	j.mu.Lock()
	r, ok := j.reqs[id]
	if !ok {
		j.resps[id] = rs
		j.mu.Unlock()
		return
	}
	delete(j.reqs, id)
	j.mu.Unlock()
	completeExchange(id, r, rs)
}

// addFailure records that an exchange got no response. It completes once the
// request half arrives, so a failed exchange is recorded like any other.
func (j *exchangeJoiner) addFailure(id int, info *exchange.Error, dur time.Duration, conn *exchange.ConnInfo, timings *exchange.Timings) {
	j.addResponse(id, capturedResponse{facts: responseFacts{duration: dur}, err: info, failConn: conn, failTimings: timings})
}

// drop abandons an exchange that will never complete, such as one whose
// upstream request failed. The request half may still be in flight -- the
// transport closes the body after the failure is reported -- so its arrival
// is remembered and discarded.
func (j *exchangeJoiner) drop(id int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	_, hadReq := j.reqs[id]
	delete(j.reqs, id)
	delete(j.resps, id)
	if !hadReq {
		j.dropped[id] = struct{}{}
	}
}

// pending reports how many halves are waiting for a partner.
func (j *exchangeJoiner) pending() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.reqs) + len(j.resps) + len(j.dropped)
}

// completeExchange hands a finished exchange to the active output, the
// digest and --fail-on, and to each capture that wants it.
func completeExchange(id int, r capturedRequest, rs capturedResponse) {
	untrack(id)
	e := buildExchange(id, r, rs, false)
	hasAuth := len(r.facts.headers.Values("Authorization")) > 0
	loc := ""
	if rs.err == nil && rs.facts.headers != nil {
		loc = rs.facts.headers.Get("Location")
	}
	runStats.observeAndAdd(e, hasAuth, loc)
	currentSink().exchange(e)
	if recordMode {
		rec := buildExchange(id, r, rs, true)
		rec.Cause = e.Cause
		writeRecord(rec)
	}
	ruleLabels.Delete(id)
}

// recordTunnelExchange records a CONNECT tunnel event (a client TLS handshake
// rejection, or a relayed non-HTTP tunnel) as a first-class exchange.
func recordTunnelExchange(kind, targetURL string, status int, startTime time.Time, dur time.Duration, errInfo *exchange.Error, tun *exchange.TunnelInfo) {
	recordTunnel(nextReqID(), kind, targetURL, status, startTime, dur, errInfo, tun)
}

func recordTunnel(id int, kind, targetURL string, status int, startTime time.Time, dur time.Duration, errInfo *exchange.Error, tun *exchange.TunnelInfo) {
	e := &exchange.Exchange{
		V:          exchange.Version,
		Session:    recordSession,
		ID:         id,
		Time:       exchange.FormatTime(startTime),
		Kind:       kind,
		Method:     "CONNECT",
		URL:        targetURL,
		Status:     status,
		DurationMs: millis(dur),
		Request:    exchange.Message{Headers: exchange.Headers{}},
		Error:      errInfo,
		Tunnel:     tun,
	}
	runStats.observeAndAdd(e, false, "")
	if tuiMode {
		tuiSend(tuiReqMsg{tuiEntryFrom(e)})
	} else {
		currentSink().exchange(e)
	}
	if recordMode {
		writeRecord(e)
	}
}

// discardReqID cleans up per-request state when a request was logged but will
// never be reported as completed or failed.
func discardReqID(reqID int) {
	untrack(reqID)
	ruleLabels.Delete(reqID)
	reqStartMu.Lock()
	delete(reqStartTimes, reqID)
	reqStartMu.Unlock()
	if recordMode {
		captures.drop(reqID)
	}
}
