package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hxddh/https-traffic-inspector/v5/internal/exchange"
	"github.com/hxddh/https-traffic-inspector/v5/internal/rules"
	"github.com/hxddh/https-traffic-inspector/v5/internal/textsafe"
)

// ---- forwarding ----

// inflight counts exchanges still being relayed. The wrapped command can see
// the last byte of a response before httpmon has read the upstream's
// end-of-stream -- with an HTTP/2 upstream they arrive separately -- so
// when the command exits, its final exchange may not be logged, recorded or
// added to the HAR yet.
var inflight atomic.Int64

// drainInflight waits, up to max, for in-flight exchanges to finish.
func drainInflight(max time.Duration) {
	deadline := time.Now().Add(max)
	for inflight.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
}

// forwardRequest sends req upstream through client and relays the response to
// w. Every proxied request takes this path, whether it arrived as a plain
// proxy request or inside a CONNECT tunnel, over HTTP/1.1 or HTTP/2.
// req.URL must already be absolute; its host is where the request is sent.
//
// keepHost sends the client's own Host (or :authority) upstream rather than
// the URL's host. Inside a tunnel the URL holds the CONNECT target, host:port,
// while the request names the site it wants; rewriting Host to the target
// made every HTTPS upstream see "Host: example.com:443" and sent requests whose
// Host differs from the tunnel to the wrong virtual host. A plain proxy
// request is addressed by its absolute URI (RFC 9112 §3.2.2), so there the
// URL's host is the right one.
func forwardRequest(w http.ResponseWriter, req *http.Request, client *http.Client, keepHost bool) {
	inflight.Add(1)
	defer inflight.Add(-1)

	// An HTTP/1 server otherwise stops reading the request as soon as the
	// response starts, cutting off an upload the upstream answers early.
	http.NewResponseController(w).EnableFullDuplex() //nolint:errcheck // HTTP/2 always is

	// A body known to be empty must reach the transport as http.NoBody, or it
	// reads as "length unknown" and goes upstream as Transfer-Encoding:
	// chunked, which S3 and others reject. HTTP/1.1 servers already hand one
	// over; the HTTP/2 server does not.
	if req.ContentLength == 0 && req.Body != nil && req.Body != http.NoBody {
		req.Body.Close() //nolint:errcheck
		req.Body = http.NoBody
	}

	shouldLog := matchesFilter(req)
	var reqID int
	var facts *requestFacts
	if shouldLog {
		reqID, facts = logRequestFacts(req)
	}

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	rule := applyRules(w, req, stripDefaultPort(host, req.URL.Scheme), reqID, facts)
	if rule.done {
		return
	}

	traceCtx, tr := withUpstreamTrace(req.Context())
	proxyReq, err := http.NewRequestWithContext(traceCtx, req.Method, req.URL.String(), req.Body)
	if err != nil {
		if req.Body != nil {
			req.Body.Close() //nolint:errcheck
		}
		if shouldLog {
			logFailure(reqID, facts, err)
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if keepHost && req.Host != "" {
		proxyReq.Host = req.Host
	}
	if m := rule.mapTo; m != nil {
		// Mapped: the request goes to, and names, the other host.
		proxyReq.URL.Scheme, proxyReq.URL.Host, proxyReq.Host = m.scheme, m.host, m.host
		if client != h2cClient || m.scheme == "https" {
			client = upstreamClient
		}
		if isSelfURL(proxyReq.URL) {
			err := fmt.Errorf("--map sends this request to httpmon itself (%s)", m.host)
			proxyReq.Body.Close() //nolint:errcheck
			if shouldLog {
				logFailure(reqID, facts, err)
			}
			http.Error(w, "httpmon: "+err.Error(), http.StatusLoopDetected)
			return
		}
	}
	proxyReq.Header = req.Header.Clone()
	proxyReq.ContentLength = req.ContentLength
	// The server in front of this handler has already answered any
	// Expect: 100-continue; asking the upstream again only adds a round trip.
	proxyReq.Header.Del("Expect")
	removeHopByHopHeaders(proxyReq.Header)
	applyHeaderRules(rule.headers, "request", proxyReq.Header)
	noDefaultUserAgent(proxyReq.Header)

	stop1xx := relay1xx(w, req, tr)
	resp, err := client.Do(proxyReq)
	stop1xx()
	if err != nil {
		canceled := errors.Is(err, context.Canceled)
		if shouldLog {
			logFailureTraced(reqID, facts, err, tr)
		} else if !canceled {
			noticef("upstream request to %s failed: %v", req.URL.Host, err)
		}
		warnTLSVerification(req.URL.Hostname(), err)
		// The client gets the same description the output shows: its own
		// URL rather than the dialled address, and the kind of failure.
		info := exchange.Describe(err, textsafe.MaskURL(requestDisplayURL(req)))
		http.Error(w, "httpmon: "+info.Kind+": "+info.Message, http.StatusBadGateway)
		return
	}
	applyHeaderRules(rule.headers, "response", resp.Header)
	if shouldLog {
		logResponseTraced(resp, reqID, tr)
	}
	// Close whatever resp.Body is by now: logResponse wraps it in a sampler,
	// and a deferred resp.Body.Close() bound earlier would close the original
	// underneath it. The sampler would then never report, and an exchange
	// whose copy stopped short of EOF was never logged or recorded at all.
	defer func() { resp.Body.Close() }() //nolint:errcheck

	h := w.Header()
	for k, v := range resp.Header {
		h[k] = v
	}
	removeHopByHopHeaders(h)
	noDefaultResponseHeaders(h)
	w.WriteHeader(resp.StatusCode)

	// Flush as the body is written: buffering here would hold a streaming
	// response until the stream ended. The head goes out at once when a body
	// follows, so a client sees it as early as it would directly.
	fl, _ := w.(http.Flusher)
	if fl != nil && resp.ContentLength != 0 && req.Method != http.MethodHead {
		fl.Flush()
	}
	if rule.reset > 0 {
		// A "reset after" fault: part of the body, then a dropped connection.
		copyFlushing(w, io.LimitReader(resp.Body, rule.reset), fl) //nolint:errcheck
		resp.Body.Close()                                          //nolint:errcheck
		panic(http.ErrAbortHandler)
	}
	if err := copyFlushing(w, resp.Body, fl); err != nil {
		// The body broke off. Returning normally would end the response as if
		// it were complete, and the client would take half of it for the
		// whole; aborting breaks the client's connection (or HTTP/2 stream)
		// the way the upstream's broke.
		resp.Body.Close() //nolint:errcheck
		panic(http.ErrAbortHandler)
	}

	// Trailers are known only once the body has been read. gRPC carries its
	// status in them, so dropping them breaks every call.
	for k, vv := range resp.Trailer {
		h[http.TrailerPrefix+k] = vv
	}
}

// handleHTTP serves a plain (absolute-form) proxy request.
func handleHTTP(w http.ResponseWriter, req *http.Request) {
	u := *req.URL
	if u.Scheme == "" {
		u.Scheme = "http"
	}
	if u.Host == "" {
		u.Host = req.Host
	}
	req.URL = &u
	if isSelfURL(req.URL) {
		serveSelf(w, req)
		return
	}

	if isWebSocketUpgrade(req) {
		handleWebSocket(w, req, false)
		return
	}
	forwardRequest(w, req, upstreamClient, false)
}

// ---- WebSocket ----

func isWebSocketUpgrade(req *http.Request) bool {
	return req.ProtoMajor == 1 && strings.EqualFold(req.Header.Get("Upgrade"), "websocket")
}

// handleWebSocket completes an upgrade handshake with the upstream and then
// splices the two connections. An upgraded connection is no longer HTTP, so it
// cannot go through the shared transport.
func handleWebSocket(w http.ResponseWriter, req *http.Request, useTLS bool) {
	inflight.Add(1)
	defer inflight.Add(-1)

	shouldLog := matchesFilter(req)
	var reqID int
	var facts *requestFacts
	if shouldLog {
		reqID, facts = logRequestFacts(req)
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		if shouldLog {
			discardReqID(reqID)
		}
		http.Error(w, "WebSocket upgrade requires HTTP/1.1", http.StatusHTTPVersionNotSupported)
		return
	}

	// --map and request --header rules apply to the handshake as they do to
	// any request; mocks and faults do not.
	out, name := req, req.URL.Hostname()
	if n := upstreamName(clientConnOf(req), req.URL); n != "" {
		name = n
	}
	var hdrRules []*rules.Rule
	if !activeRules.Empty() {
		target := req.URL.Path
		if req.URL.RawQuery != "" {
			target += "?" + req.URL.RawQuery
		}
		host := req.Host
		if host == "" {
			host = req.URL.Host
		}
		d := activeRules.Decide(req.Method, stripDefaultPort(host, req.URL.Scheme), target, req.Header)
		hdrRules = d.Headers
		for _, h := range hdrRules {
			if facts != nil {
				setRuleLabel(reqID, h.Label())
			}
		}
		out = req.Clone(req.Context())
		applyHeaderRules(hdrRules, "request", out.Header)
		if m := d.Map; m != nil {
			if facts != nil {
				setRuleLabel(reqID, m.Label())
			}
			out.URL.Scheme, out.URL.Host, out.Host = m.To.Scheme, m.To.Host, m.To.Host
			useTLS, name = m.To.Scheme == "https", out.URL.Hostname()
		}
	}
	noDefaultUserAgent(out.Header)

	port := "80"
	if useTLS {
		port = "443"
	}
	hostport := hostPortDefault(out.URL, port)
	ctx, tr := withUpstreamTrace(req.Context())
	upConn, err := dialUpstream(ctx, hostport, name, useTLS)
	if err != nil {
		if shouldLog {
			logFailureTraced(reqID, facts, err, tr)
		}
		warnTLSVerification(name, err)
		http.Error(w, textsafe.MaskURL(err.Error()), http.StatusBadGateway)
		return
	}
	defer upConn.Close()
	var cs *tls.ConnectionState
	if tc, ok := upConn.(*tls.Conn); ok {
		st := tc.ConnectionState()
		cs = &st
	}
	tr.gotConn(upConn, cs)

	clientConn, rw, err := hj.Hijack()
	if err != nil {
		if shouldLog {
			logFailure(reqID, facts, err)
		}
		return
	}
	defer clientConn.Close()
	// The upstream sees the request as the client sent it, Host included.
	spliceWebSocket(upConn, out, clientConn, rw.Writer, rw.Reader, reqID, facts, tr, func(h http.Header) {
		applyHeaderRules(hdrRules, "response", h)
	})
}

// ---- CONNECT tunnels ----

// handleConnect terminates a CONNECT tunnel and serves whatever the client
// speaks inside it: TLS (HTTP/1.1 or HTTP/2, chosen by ALPN) or cleartext
// (HTTP/1.1, or HTTP/2 with prior knowledge, which is how an insecure gRPC
// client talks through a proxy).
func handleConnect(w http.ResponseWriter, r *http.Request) {
	if isSelfTarget(r.Host) {
		http.Error(w, "httpmon: this is the proxy's own address", http.StatusLoopDetected)
		return
	}
	currentSink().connect(r.Host)
	startTime := time.Now()
	shouldLog := matchesFilter(r)

	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}

	// Check hijacking support before sending 200 so we can still return a proper HTTP error.
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		noticef("hijack error for %s: %v", host, err)
		return
	}

	// Write the tunnel response directly rather than through ResponseWriter.
	// net/http would add Date and Transfer-Encoding: chunked, which RFC 9110
	// §9.3.6 forbids on a 2xx CONNECT response: the client then waits for a
	// terminating chunk that never arrives and the command hangs.
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		clientConn.Close() //nolint:errcheck
		return
	}

	// The first byte tells TLS (a handshake record) from cleartext. A client
	// that sends nothing is waiting for the server to speak first (SMTP, SSH,
	// MySQL…): that is not HTTP, so the tunnel is relayed untouched.
	br := bufio.NewReader(clientConn)
	conn := &bufferedConn{Conn: clientConn, r: br}
	clientConn.SetReadDeadline(time.Now().Add(clientFirstByteWait)) //nolint:errcheck
	first, err := br.Peek(1)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			clientConn.SetReadDeadline(time.Time{}) //nolint:errcheck
			relayOpaque(conn, r.Host, host, shouldLog, startTime)
			return
		}
		clientConn.Close() //nolint:errcheck
		return
	}

	if first[0] != tlsHandshakeRecord {
		clientConn.SetReadDeadline(time.Time{}) //nolint:errcheck
		if !looksLikeHTTP(first[0]) {
			relayOpaque(conn, r.Host, host, shouldLog, startTime)
			return
		}
		plainTunnels.serve(conn, newTunnelClient(r, startTime, false))
		return
	}
	clientConn.SetReadDeadline(time.Now().Add(tunnelSetupTimeout)) //nolint:errcheck

	tlsConn := tls.Server(conn, &tls.Config{
		// The client checks the certificate against the name it sent as SNI,
		// which need not be the CONNECT target: a client that resolved the
		// name itself connects to an IP address.
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != "" {
				return generateCert(hello.ServerName)
			}
			return generateCert(host)
		},
		NextProtos: []string{"h2", "http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		kind, msg := describeClientTLSError(host, err)
		noticef("%s", msg)
		if shouldLog {
			recordTunnelExchange("connect", "https://"+stripDefaultPort(r.Host, "https"), 0, startTime, time.Since(startTime),
				&exchange.Error{Kind: kind, Message: msg}, nil)
		}
		clientConn.Close() //nolint:errcheck
		return
	}
	clientConn.SetReadDeadline(time.Time{}) //nolint:errcheck
	c := newTunnelClient(r, startTime, shouldLog)
	c.sni = tlsConn.ConnectionState().ServerName
	tlsTunnels.serve(tlsConn, c)
}

// describeClientTLSError tells a client that rejected httpmon's certificate
// from one whose handshake failed for another reason, so that nobody goes
// looking for a CA problem that is not there.
func describeClientTLSError(host string, err error) (kind, msg string) {
	msg = fmt.Sprintf("TLS handshake with the client for %s failed: %v", host, err)
	text := err.Error()
	switch {
	case strings.Contains(text, "remote error") &&
		(strings.Contains(text, "certificate") || strings.Contains(text, "unknown authority")):
		return exchange.KindClientTLS, msg + " (does the client trust httpmon's CA?)"
	case errors.Is(err, io.EOF), exchange.Classify(err) == exchange.KindReset:
		// Some clients say nothing when they distrust a certificate.
		return exchange.KindClientTLSOther, msg + " (the client closed the connection; it may have given up, or may not trust httpmon's CA)"
	}
	return exchange.KindClientTLSOther, msg
}

const (
	tlsHandshakeRecord = 0x16
	tunnelSetupTimeout = 30 * time.Second
	// clientFirstByteWait is how long a tunnel may stay silent before it is
	// taken to carry a server-first protocol. TLS and HTTP clients speak
	// immediately after the CONNECT response.
	clientFirstByteWait = time.Second
)

// looksLikeHTTP reports whether a cleartext tunnel opens like HTTP: a method
// token (GET, POST…) or the HTTP/2 preface "PRI", all uppercase ASCII.
func looksLikeHTTP(first byte) bool {
	return first >= 'A' && first <= 'Z'
}

// relayOpaque splices a tunnel that does not carry HTTP straight to its
// target. Breaking it would break the wrapped command for traffic httpmon
// cannot show anyway.
func relayOpaque(client net.Conn, target, host string, shouldLog bool, startTime time.Time) {
	if !jsonMode && !tuiMode && !summaryMode {
		emitText(paint(colYellow, fmt.Sprintf("    %s: not HTTP, relayed without inspection", textsafe.Line(target))) + "\n\n")
	}
	up, err := dialUpstream(context.Background(), target, host, false)
	if err != nil {
		noticef("tunnel to %s failed: %v", target, err)
		if shouldLog {
			recordTunnelExchange("connect", target, 0, startTime, time.Since(startTime), exchange.Describe(err, target), nil)
		}
		client.Close() //nolint:errcheck
		return
	}
	inflightTunnels.Add(1)
	defer inflightTunnels.Add(-1)
	t := &openTunnel{target: target, start: startTime}
	if shouldLog {
		t.id = nextReqID()
		openTunnels.Store(t, struct{}{})
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(countWriter{up, &t.up}, client); closeWrite(up); done <- struct{}{} }()       //nolint:errcheck
	go func() { io.Copy(countWriter{client, &t.down}, up); closeWrite(client); done <- struct{}{} }() //nolint:errcheck
	<-done
	<-done
	up.Close()     //nolint:errcheck
	client.Close() //nolint:errcheck
	if shouldLog {
		t.record(false)
	}
}

// openTunnel is a relayed tunnel; those still open when the run ends are
// recorded as such rather than lost.
type openTunnel struct {
	id       int
	target   string
	start    time.Time
	up, down atomic.Int64
	once     sync.Once
}

var (
	openTunnels     sync.Map // *openTunnel -> struct{}
	inflightTunnels atomic.Int64
)

func (t *openTunnel) record(open bool) {
	t.once.Do(func() {
		openTunnels.Delete(t)
		recordTunnel(t.id, "tunnel", t.target, http.StatusOK, t.start, time.Since(t.start), nil,
			&exchange.TunnelInfo{Target: t.target, BytesUp: t.up.Load(), BytesDown: t.down.Load(), Open: open})
	})
}

// finishTunnels gives tunnels a moment to close -- the command's exit closes
// its end of them -- and records those that stay open.
func finishTunnels() {
	deadline := time.Now().Add(tunnelDrainTimeout)
	for inflightTunnels.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	openTunnels.Range(func(k, _ any) bool {
		k.(*openTunnel).record(true)
		return true
	})
}

const tunnelDrainTimeout = 300 * time.Millisecond

// countWriter counts what is written through it.
type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	return n, err
}

// closeWrite half-closes c when it supports it, so each direction of a
// relay can finish independently; otherwise it closes c entirely.
func closeWrite(c net.Conn) {
	type closeWriter interface{ CloseWrite() error }
	if bc, ok := c.(*bufferedConn); ok {
		c = bc.Conn
	}
	if cw, ok := c.(closeWriter); ok {
		cw.CloseWrite() //nolint:errcheck
		return
	}
	c.Close() //nolint:errcheck
}

// bufferedConn is a net.Conn whose reads first drain the bytes peeked to
// classify the tunnel.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// tunnelServer serves the connections handed to it from CONNECT tunnels with
// a standard http.Server, which brings HTTP/2, Expect: 100-continue, keep-alive
// and response framing with it.
type tunnelServer struct {
	once    sync.Once
	h2c     bool // cleartext: accept HTTP/2 with prior knowledge
	ln      *connListener
	clients sync.Map // net.Conn -> *clientConn
}

var (
	tlsTunnels   = &tunnelServer{}
	plainTunnels = &tunnelServer{h2c: true}
)

// clientConn is one connection from a client: directly to the proxy, or the
// connection inside a CONNECT tunnel, which keeps the outer one's id.
type clientConn struct {
	id     int
	addr   string
	target string // the CONNECT target (host:port), in a tunnel
	sni    string // the name the client asked for in its TLS handshake
	start  time.Time
	log    bool // record the connection if it closes without a request
	served atomic.Bool
}

type clientConnKey struct{}

var clientConnIDs atomic.Int64

// withClientConn numbers a connection accepted by the proxy.
func withClientConn(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, clientConnKey{}, &clientConn{id: int(clientConnIDs.Add(1)), addr: c.RemoteAddr().String()})
}

func clientConnOf(r *http.Request) *clientConn {
	c, _ := r.Context().Value(clientConnKey{}).(*clientConn)
	return c
}

func newTunnelClient(connect *http.Request, start time.Time, log bool) *clientConn {
	c := &clientConn{target: connect.Host, start: start, log: log}
	if outer := clientConnOf(connect); outer != nil {
		c.id, c.addr = outer.id, outer.addr
	}
	return c
}

func (t *tunnelServer) serve(c net.Conn, client *clientConn) {
	t.once.Do(t.start)
	t.clients.Store(c, client)
	t.ln.push(c)
}

// closed records a tunnel the client closed right after its TLS handshake,
// without sending a request. A client that rejects the certificate only after
// the handshake looks like this, and would otherwise leave no trace.
func (c *clientConn) closed() {
	if !c.log || c.served.Load() {
		return
	}
	recordTunnelExchange("connect", "https://"+stripDefaultPort(c.target, "https"), http.StatusOK, c.start, time.Since(c.start), nil,
		&exchange.TunnelInfo{Target: c.target, Unused: true})
}

func (t *tunnelServer) start() {
	t.ln = newConnListener()
	srv := &http.Server{
		Handler: http.HandlerFunc(handleTunnelRequest),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if client, ok := t.clients.Load(c); ok {
				return context.WithValue(ctx, clientConnKey{}, client)
			}
			return ctx
		},
		ConnState: func(c net.Conn, s http.ConnState) {
			if s == http.StateClosed || s == http.StateHijacked {
				if client, ok := t.clients.LoadAndDelete(c); ok && s == http.StateClosed {
					client.(*clientConn).closed()
				}
			}
		},
		ReadHeaderTimeout: 30 * time.Second,
		// Per-connection errors (a client hanging up mid-request) are routine
		// here and would only clutter the captured output.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	if t.h2c {
		p := new(http.Protocols)
		p.SetHTTP1(true)
		p.SetUnencryptedHTTP2(true)
		srv.Protocols = p
	}
	go srv.Serve(t.ln) //nolint:errcheck
}

// handleTunnelRequest serves one request received inside a CONNECT tunnel.
func handleTunnelRequest(w http.ResponseWriter, r *http.Request) {
	c := clientConnOf(r)
	c.served.Store(true)
	u := *r.URL
	u.Scheme = "http"
	if r.TLS != nil {
		u.Scheme = "https"
	}
	u.Host = c.target
	r.URL = &u

	if isWebSocketUpgrade(r) {
		handleWebSocket(w, r, r.TLS != nil)
		return
	}

	client := upstreamClient
	if r.ProtoMajor == 2 && r.TLS == nil {
		// The client spoke cleartext HTTP/2, so the upstream expects it too:
		// an insecure gRPC server does not speak HTTP/1.1 at all.
		client = h2cClient
	}
	if name := upstreamName(c, &u); name != "" {
		client = sniClient(c.target, name)
	}
	forwardRequest(w, r, client, true)
}

// upstreamName is the TLS server name to use upstream when the client asked
// for one other than the host it connected to, or "".
func upstreamName(c *clientConn, u *url.URL) string {
	if c == nil || c.sni == "" || u.Scheme != "https" || strings.EqualFold(c.sni, u.Hostname()) {
		return ""
	}
	return c.sni
}

// connListener is a net.Listener fed by hand, so an http.Server can serve
// connections that were accepted elsewhere.
type connListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newConnListener() *connListener {
	return &connListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *connListener) push(c net.Conn) {
	select {
	case l.conns <- c:
	case <-l.closed:
		c.Close() //nolint:errcheck
	}
}

func (l *connListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *connListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *connListener) Addr() net.Addr { return tunnelAddr{} }

type tunnelAddr struct{}

func (tunnelAddr) Network() string { return "tunnel" }
func (tunnelAddr) String() string  { return "connect-tunnel" }

// ---- upstream dialing for spliced connections ----

// dialUpstream opens a raw connection to hostport for a WebSocket splice,
// through the upstream proxy when one applies.
func dialUpstream(ctx context.Context, hostport, serverName string, useTLS bool) (net.Conn, error) {
	if useTLS {
		return dialUpstreamTLS(ctx, hostport, serverName)
	}
	d := &net.Dialer{Timeout: upstreamDialTimeout}
	p, err := upstreamProxyFor(&url.URL{Scheme: "http", Host: hostport})
	if err != nil {
		return nil, err
	}
	if p == nil {
		return d.DialContext(ctx, "tcp", hostport)
	}
	return dialProxyTunnel(ctx, d, p, hostport)
}
