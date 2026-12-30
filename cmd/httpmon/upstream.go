package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"time"
)

var (
	upstreamClient *http.Client
	// h2cClient speaks cleartext HTTP/2 upstream, for clients that spoke it
	// to httpmon: an insecure gRPC server accepts nothing else.
	h2cClient *http.Client
)

// upstreamCert is the client certificate shown to upstreams that ask for one
// (--client-cert, --client-key); nil for none.
var upstreamCert *tls.Certificate

func upstreamTLSConfig(insecure bool) *tls.Config {
	cfg := &tls.Config{InsecureSkipVerify: insecure} //nolint:gosec // opt-in via --insecure-upstream
	if upstreamCert != nil {
		cfg.Certificates = []tls.Certificate{*upstreamCert}
	}
	return cfg
}

// loadClientCert reads --client-cert and --client-key. The key may be in the
// certificate's file.
func loadClientCert(certFile, keyFile string) error {
	if certFile == "" {
		if keyFile != "" {
			return errors.New("--client-key needs --client-cert")
		}
		return nil
	}
	if keyFile == "" {
		keyFile = certFile
	}
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("--client-cert: %w", err)
	}
	upstreamCert = &c
	return nil
}

// newUpstreamClient builds the shared client used for all upstream requests.
// When insecure is true, upstream certificates are not verified.
//
// Requests go through upstreamProxy, falling back to the environment's proxy
// settings. httpmon only injects its own address into the *subprocess*
// environment, so reading the environment here picks up the outer proxy rather
// than looping back into httpmon.
//
// Every upstream path -- proxied requests, replay and WebSocket tunnels --
// resolves its proxy through upstreamProxyFor, so none of them can bypass it.
func newUpstreamClient(insecure bool) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:           func(r *http.Request) (*url.URL, error) { return upstreamProxyFor(r.URL) },
			TLSClientConfig: upstreamTLSConfig(insecure),
			// A custom TLS config otherwise turns HTTP/2 off. Without it gRPC
			// cannot work, and every HTTP/2 client is silently downgraded.
			ForceAttemptHTTP2: true,
			// The transport would otherwise add "Accept-Encoding: gzip" to a
			// request that had none and decompress the reply itself: the
			// upstream would see a request the client never sent, and the
			// logged request would not be the one that went out.
			DisableCompression:  true,
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     90 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// sniClients holds a client per CONNECT target and TLS server name, for
// tunnels whose client asks for a name other than the host it connected to.
// They cannot share upstreamClient: it pools connections by address alone.
var (
	sniClients   = map[[2]string]*http.Client{}
	sniClientsMu sync.Mutex
)

const maxSNIClients = 64

func sniClient(target, name string) *http.Client {
	key := [2]string{target, strings.ToLower(name)}
	sniClientsMu.Lock()
	defer sniClientsMu.Unlock()
	if c, ok := sniClients[key]; ok {
		return c
	}
	if len(sniClients) >= maxSNIClients {
		for k, c := range sniClients {
			c.CloseIdleConnections()
			delete(sniClients, k)
			break
		}
	}
	c := newUpstreamClient(insecureUpstream)
	c.Transport.(*http.Transport).TLSClientConfig.ServerName = name
	sniClients[key] = c
	return c
}

// noDefaultUserAgent stops net/http from naming itself to the upstream when
// the client sent no User-Agent: a nil entry means "send none".
func noDefaultUserAgent(h http.Header) {
	if _, ok := h["User-Agent"]; !ok {
		h["User-Agent"] = nil
	}
}

// noDefaultResponseHeaders stops net/http from adding headers the upstream
// did not send.
func noDefaultResponseHeaders(h http.Header) {
	for _, k := range []string{"Date", "Content-Type"} {
		if _, ok := h[k]; !ok {
			h[k] = nil
		}
	}
}

// relay1xx passes the upstream's interim responses, such as 103 Early Hints,
// on to the client. The returned function ends that: the transport may still
// be reading when the request is abandoned, and w must not be used by then.
func relay1xx(w http.ResponseWriter, req *http.Request, tr *upstreamTrace) (stop func()) {
	if !req.ProtoAtLeast(1, 1) {
		return func() {} // HTTP/1.0 has no interim responses
	}
	var mu sync.Mutex
	stopped := false
	tr.setOn1xx(func(code int, h http.Header) {
		mu.Lock()
		defer mu.Unlock()
		if stopped || code == http.StatusContinue || code == http.StatusSwitchingProtocols {
			return
		}
		out := w.Header()
		for k, v := range h {
			out[k] = v
		}
		w.WriteHeader(code)
		clear(out) // they belong to the interim response only
	})
	return func() {
		mu.Lock()
		stopped = true
		mu.Unlock()
	}
}

// newH2CClient builds the client for cleartext HTTP/2 upstreams.
func newH2CClient() *http.Client {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	return &http.Client{
		Transport: &http.Transport{
			Proxy:              func(r *http.Request) (*url.URL, error) { return upstreamProxyFor(r.URL) },
			Protocols:          p,
			DisableCompression: true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// upstreamProxyFor returns the proxy httpmon's own traffic to u goes through,
// or nil to connect directly: --upstream-proxy when set, else the environment.
func upstreamProxyFor(u *url.URL) (*url.URL, error) {
	if upstreamProxy != nil {
		return upstreamProxy, nil
	}
	return http.ProxyFromEnvironment(&http.Request{URL: u})
}

// upstreamDialTimeout bounds connecting to an upstream or proxy and completing
// the TLS handshake, matching what the upstream transport allows.
const upstreamDialTimeout = 30 * time.Second

// dialUpstreamTLS opens a TLS connection to hostport for a WebSocket splice,
// tunnelling through the upstream proxy when one applies. The splice needs a
// raw connection, which the shared http.Transport cannot hand out, but it must
// follow the same route and verification policy as every other request.
func dialUpstreamTLS(ctx context.Context, hostport, serverName string) (net.Conn, error) {
	cfg := upstreamTLSConfig(insecureUpstream)
	cfg.ServerName = serverName
	d := &net.Dialer{Timeout: upstreamDialTimeout}

	p, err := upstreamProxyFor(&url.URL{Scheme: "https", Host: hostport})
	if err != nil {
		return nil, err
	}
	var raw net.Conn
	if p == nil {
		raw, err = d.DialContext(ctx, "tcp", hostport)
	} else {
		raw, err = dialProxyTunnel(ctx, d, p, hostport)
	}
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, cfg)
	hsCtx, cancel := context.WithTimeout(ctx, upstreamDialTimeout)
	defer cancel()
	trace := httptrace.ContextClientTrace(ctx)
	if trace != nil && trace.TLSHandshakeStart != nil {
		trace.TLSHandshakeStart()
	}
	err = tc.HandshakeContext(hsCtx)
	if trace != nil && trace.TLSHandshakeDone != nil {
		trace.TLSHandshakeDone(tc.ConnectionState(), err)
	}
	if err != nil {
		raw.Close() //nolint:errcheck
		return nil, err
	}
	return tc, nil
}

// dialProxyTunnel connects to proxy p and asks it, with CONNECT, for a tunnel
// to target.
func dialProxyTunnel(ctx context.Context, d *net.Dialer, p *url.URL, target string) (net.Conn, error) {
	var (
		conn net.Conn
		err  error
	)
	switch p.Scheme {
	case "http", "":
		conn, err = d.DialContext(ctx, "tcp", hostPortDefault(p, "80"))
	case "https":
		conn, err = tls.DialWithDialer(d, "tcp", hostPortDefault(p, "443"), &tls.Config{ServerName: p.Hostname()})
	default:
		return nil, fmt.Errorf("upstream proxy scheme %q is not supported for WebSocket tunnels", p.Scheme)
	}
	if err != nil {
		return nil, err
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: make(http.Header),
	}
	if p.User != nil {
		pass, _ := p.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(p.User.Username() + ":" + pass))
		req.Header.Set("Proxy-Authorization", "Basic "+cred)
	}

	conn.SetDeadline(time.Now().Add(upstreamDialTimeout)) //nolint:errcheck
	if err := req.Write(conn); err != nil {
		conn.Close() //nolint:errcheck
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close() //nolint:errcheck
		return nil, err
	}
	resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		conn.Close() //nolint:errcheck
		return nil, fmt.Errorf("upstream proxy refused CONNECT %s: %s", target, resp.Status)
	}
	// The server speaks first only after our TLS ClientHello, so anything
	// already buffered here would be lost; treat it as a protocol error.
	if br.Buffered() > 0 {
		conn.Close() //nolint:errcheck
		return nil, fmt.Errorf("upstream proxy sent unexpected data after CONNECT %s", target)
	}
	conn.SetDeadline(time.Time{}) //nolint:errcheck
	return conn, nil
}

func hostPortDefault(u *url.URL, port string) string {
	if u.Port() != "" {
		return u.Host
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// isTLSVerificationError reports whether err came from upstream certificate
// verification, so the user can be pointed at --insecure-upstream.
func isTLSVerificationError(err error) bool {
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return true
	}
	var unknownAuthority x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var invalidErr x509.CertificateInvalidError
	return errors.As(err, &unknownAuthority) ||
		errors.As(err, &hostnameErr) ||
		errors.As(err, &invalidErr)
}

// warnTLSVerification prints an actionable hint when an upstream request fails
// certificate verification.
func warnTLSVerification(host string, err error) {
	if insecureUpstream || !isTLSVerificationError(err) {
		return
	}
	noticef("upstream TLS verification failed for %s; re-run with --insecure-upstream to bypass", host)
}

// bodyAllowedForStatus mirrors net/http's unexported helper of the same name:
// 1xx, 204 and 304 responses carry no body, so they must not be given body
// framing headers.
func bodyAllowedForStatus(status int) bool {
	switch {
	case status >= 100 && status <= 199:
		return false
	case status == http.StatusNoContent, status == http.StatusNotModified:
		return false
	}
	return true
}

// hopByHopHeaders lists the standard hop-by-hop headers defined in RFC 7230 §6.1.
// Proxy-Connection is not in the RFC but is sent by curl and others to the
// proxy, and must not reach the origin either.
var hopByHopHeaders = []string{
	"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade",
}

// removeHopByHopHeaders strips hop-by-hop headers from h per RFC 7230 §6.1.
// It also removes any headers named in the Connection header value.
//
// "TE: trailers" survives: it is the one TE value HTTP/2 permits, and gRPC
// servers reject a call without it.
func removeHopByHopHeaders(h http.Header) {
	wantsTrailers := false
	for _, v := range h.Values("TE") {
		for _, f := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(f), "trailers") {
				wantsTrailers = true
			}
		}
	}
	defer func() {
		if wantsTrailers {
			h.Set("TE", "trailers")
		}
	}()

	for _, v := range h["Connection"] {
		for _, f := range strings.Split(v, ",") {
			h.Del(strings.TrimSpace(f))
		}
	}
	for _, hdr := range hopByHopHeaders {
		h.Del(hdr)
	}
}

// writeConnError writes an HTTP error response directly onto a raw connection.
// Used inside a CONNECT tunnel where http.ResponseWriter is no longer available.
func writeConnError(w io.Writer, statusCode int, msg string) {
	resp := &http.Response{
		StatusCode: statusCode,
		Status:     fmt.Sprintf("%d %s", statusCode, http.StatusText(statusCode)),
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Body:       io.NopCloser(strings.NewReader(msg)),
		Header:     make(http.Header),
		Close:      true,
	}
	resp.Header.Set("Content-Type", "text/plain")
	resp.Write(w) //nolint:errcheck
}
