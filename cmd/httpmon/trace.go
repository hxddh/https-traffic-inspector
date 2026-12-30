package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"sync"
	"time"

	"github.com/hxddh/https-traffic-inspector/v5/internal/exchange"
)

// connIDs assigns a small monotonic id to each upstream socket (local->remote)
// so a session shows which exchanges shared a connection, without holding
// references to net.Conn.
var (
	connIDMu   sync.Mutex
	connIDMap  = map[string]int{}
	connIDNext int
)

func lookupConnID(local, remote string) int {
	if local == "" && remote == "" {
		return 0
	}
	key := local + "->" + remote
	connIDMu.Lock()
	defer connIDMu.Unlock()
	if id, ok := connIDMap[key]; ok {
		return id
	}
	if len(connIDMap) >= 4096 {
		clear(connIDMap)
	}
	connIDNext++
	connIDMap[key] = connIDNext
	return connIDNext
}

// upstreamTrace collects phase timings and connection metadata for one upstream request.
type upstreamTrace struct {
	mu sync.Mutex

	dnsStart   time.Time
	dnsDur     time.Duration
	tcpStart   time.Time // when the dialling in progress began
	tcpDur     time.Duration
	tlsStart   time.Time
	tlsDur     time.Duration
	gotConnAt  time.Time
	wroteReqAt time.Time
	firstByte  time.Time

	hasConn    bool
	reused     bool
	connID     int
	remoteAddr string
	tlsState   *tls.ConnectionState

	dnsAddrs []string // what the host name resolved to
	dialAddr string   // the address last dialled, kept for a failed dial
	attempts []dialAttempt
	idle     time.Duration // how long a reused connection had been idle

	informational []interim
	on1xx         func(code int, h http.Header)
}

// dialAttempt is one address tried. Attempts overlap: when IPv6 does not
// answer at once, IPv4 is tried beside it ("happy eyeballs").
type dialAttempt struct {
	addr  string
	start time.Time
	dur   time.Duration
	done  bool
	err   error
}

// interim is a 1xx response received before the final one.
type interim struct {
	code   int
	at     time.Time
	header http.Header
}

const (
	maxDialAttempts  = 8
	maxInformational = 5
)

func (ut *upstreamTrace) setOn1xx(fn func(int, http.Header)) {
	ut.mu.Lock()
	ut.on1xx = fn
	ut.mu.Unlock()
}

// connecting reports whether any dial is still in progress.
func (ut *upstreamTrace) connecting() bool {
	for _, a := range ut.attempts {
		if !a.done {
			return true
		}
	}
	return false
}

func withUpstreamTrace(ctx context.Context) (context.Context, *upstreamTrace) {
	ut := &upstreamTrace{}
	ct := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			ut.mu.Lock()
			ut.dnsStart = time.Now()
			ut.mu.Unlock()
		},
		DNSDone: func(info httptrace.DNSDoneInfo) {
			ut.mu.Lock()
			if !ut.dnsStart.IsZero() {
				ut.dnsDur += time.Since(ut.dnsStart)
				ut.dnsStart = time.Time{}
			}
			ut.dnsAddrs = ut.dnsAddrs[:0]
			for i, a := range info.Addrs {
				if i == maxDNSAddrs {
					break
				}
				ut.dnsAddrs = append(ut.dnsAddrs, a.String())
			}
			ut.mu.Unlock()
		},
		ConnectStart: func(_, addr string) {
			ut.mu.Lock()
			defer ut.mu.Unlock()
			now := time.Now()
			// Overlapping dials are one connect phase, from the first start.
			if ut.tcpStart.IsZero() {
				ut.tcpStart = now
			}
			ut.dialAddr = addr
			if len(ut.attempts) < maxDialAttempts {
				ut.attempts = append(ut.attempts, dialAttempt{addr: addr, start: now})
			}
		},
		ConnectDone: func(_, addr string, err error) {
			ut.mu.Lock()
			defer ut.mu.Unlock()
			for i := range ut.attempts {
				if a := &ut.attempts[i]; a.addr == addr && !a.done {
					a.dur, a.done, a.err = time.Since(a.start), true, err
					break
				}
			}
			if ut.tcpStart.IsZero() || (err != nil && ut.connecting()) {
				return // already connected, or another address is still being tried
			}
			ut.tcpDur += time.Since(ut.tcpStart)
			ut.tcpStart = time.Time{}
		},
		Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
			ut.mu.Lock()
			if len(ut.informational) < maxInformational {
				ut.informational = append(ut.informational, interim{code: code, at: time.Now(), header: http.Header(h).Clone()})
			}
			fn := ut.on1xx
			ut.mu.Unlock()
			if fn != nil {
				fn(code, http.Header(h))
			}
			return nil
		},
		TLSHandshakeStart: func() {
			ut.mu.Lock()
			ut.tlsStart = time.Now()
			ut.mu.Unlock()
		},
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			ut.mu.Lock()
			if !ut.tlsStart.IsZero() {
				ut.tlsDur += time.Since(ut.tlsStart)
				ut.tlsStart = time.Time{}
			}
			if err == nil {
				c := cs
				ut.tlsState = &c
			}
			ut.mu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			var local, remote string
			if info.Conn != nil {
				if info.Conn.LocalAddr() != nil {
					local = info.Conn.LocalAddr().String()
				}
				if info.Conn.RemoteAddr() != nil {
					remote = info.Conn.RemoteAddr().String()
				}
			}
			id := lookupConnID(local, remote)
			ut.mu.Lock()
			ut.hasConn = true
			ut.reused = info.Reused
			ut.idle = info.IdleTime
			ut.connID = id
			ut.remoteAddr = remote
			ut.gotConnAt = time.Now()
			ut.mu.Unlock()
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			// The hook also fires when writing the request failed; only a
			// complete write moves the request on to waiting for a response.
			if info.Err != nil {
				return
			}
			ut.mu.Lock()
			ut.wroteReqAt = time.Now()
			ut.mu.Unlock()
		},
		GotFirstResponseByte: func() {
			ut.mu.Lock()
			if ut.firstByte.IsZero() {
				ut.firstByte = time.Now()
			}
			ut.mu.Unlock()
		},
	}
	return httptrace.WithClientTrace(ctx, ct), ut
}

// The three hooks below are for a WebSocket handshake, which does not go
// through the http.Transport that would report them.

func (ut *upstreamTrace) gotConn(c net.Conn, cs *tls.ConnectionState) {
	if ut == nil {
		return
	}
	id := lookupConnID(c.LocalAddr().String(), c.RemoteAddr().String())
	ut.mu.Lock()
	ut.hasConn, ut.connID, ut.remoteAddr = true, id, c.RemoteAddr().String()
	ut.gotConnAt, ut.tlsState = time.Now(), cs
	ut.mu.Unlock()
}

func (ut *upstreamTrace) wroteRequest() {
	if ut != nil {
		ut.mu.Lock()
		ut.wroteReqAt = time.Now()
		ut.mu.Unlock()
	}
}

func (ut *upstreamTrace) gotFirstByte() {
	if ut != nil {
		ut.mu.Lock()
		ut.firstByte = time.Now()
		ut.mu.Unlock()
	}
}

func (ut *upstreamTrace) finish(reqStart time.Time, headDur, totalDur time.Duration, respTLS *tls.ConnectionState) (*exchange.Timings, *exchange.ConnInfo) {
	recvDur := max(totalDur-headDur, 0)
	if ut == nil {
		return &exchange.Timings{
			WaitMs: millis(headDur),
			RecvMs: millis(recvDur),
		}, nil
	}
	ut.mu.Lock()
	defer ut.mu.Unlock()

	var sendDur time.Duration
	if !ut.gotConnAt.IsZero() && !ut.wroteReqAt.IsZero() && ut.wroteReqAt.After(ut.gotConnAt) {
		sendDur = ut.wroteReqAt.Sub(ut.gotConnAt)
	}
	waitDur := headDur - ut.dnsDur - ut.tcpDur - ut.tlsDur - sendDur
	if !ut.wroteReqAt.IsZero() && !ut.firstByte.IsZero() && ut.firstByte.After(ut.wroteReqAt) {
		waitDur = ut.firstByte.Sub(ut.wroteReqAt)
	}
	if waitDur < 0 {
		waitDur = 0
	}
	timings := &exchange.Timings{
		DNSMs:  millis(ut.dnsDur),
		TCPMs:  millis(ut.tcpDur),
		TLSMs:  millis(ut.tlsDur),
		SendMs: millis(sendDur),
		WaitMs: millis(waitDur),
		RecvMs: millis(recvDur),
	}

	cs := ut.tlsState
	if cs == nil {
		cs = respTLS
	}
	if !ut.hasConn && cs == nil {
		return timings, nil
	}
	ci := &exchange.ConnInfo{
		ID:         ut.connID,
		Reused:     ut.reused,
		RemoteAddr: ut.remoteAddr,
	}
	ut.fillConn(ci, cs, reqStart)
	return timings, ci
}

// fillConn adds what the trace learned about the connection: the resolved
// addresses and, once TLS was negotiated, its parameters and certificates.
func (ut *upstreamTrace) fillConn(ci *exchange.ConnInfo, cs *tls.ConnectionState, now time.Time) {
	ci.IdleMs = millis(ut.idle)
	// One address that worked says nothing remote_addr does not.
	if len(ut.attempts) > 1 {
		for _, a := range ut.attempts {
			d := exchange.DialAttempt{Addr: a.addr, StartMs: millis(a.start.Sub(ut.attempts[0].start)), Ms: millis(a.dur)}
			switch {
			case !a.done:
				d.Ms, d.Error = millis(time.Since(a.start)), "abandoned"
			case a.err != nil && exchange.Classify(a.err) == exchange.KindCanceled, a.err != nil && strings.Contains(a.err.Error(), "operation was canceled"):
				d.Error = "abandoned"
			case a.err != nil:
				d.Error = exchange.Classify(a.err)
			}
			ci.Attempts = append(ci.Attempts, d)
		}
	}
	if len(ut.dnsAddrs) > 0 {
		ci.DNSAddrs = append([]string(nil), ut.dnsAddrs...)
	}
	if cs != nil {
		ci.TLSVersion = tls.VersionName(cs.Version)
		ci.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
		ci.ALPN = cs.NegotiatedProtocol
		ci.TLSResumed = cs.DidResume
		fillCertInfo(ci, cs.PeerCertificates, now)
	}
}

// interims lists the 1xx responses received, timed from start.
func (ut *upstreamTrace) interims(start time.Time, headers func(http.Header) http.Header) []exchange.Interim {
	if ut == nil {
		return nil
	}
	ut.mu.Lock()
	defer ut.mu.Unlock()
	var out []exchange.Interim
	for _, i := range ut.informational {
		out = append(out, exchange.Interim{Status: i.code, AtMs: millis(i.at.Sub(start)), Headers: exchange.FromHTTP(headers(i.header))})
	}
	return out
}

// failed describes how far an upstream request got before it failed: the
// phase it was in, the time spent in each phase reached (the one in flight
// counted up to the failure), and what is known of the connection. Each
// phase's start time is cleared when that phase completes, so a start still
// set is the phase that was interrupted. It returns an empty phase and nil
// timings when the request never reached the network (for example a request
// that could not be built).
func (ut *upstreamTrace) failed(reqStart time.Time) (phase string, t *exchange.Timings, ci *exchange.ConnInfo) {
	if ut == nil {
		return "", nil, nil
	}
	now := time.Now()
	ut.mu.Lock()
	defer ut.mu.Unlock()

	dns, tcp, tlsd := ut.dnsDur, ut.tcpDur, ut.tlsDur
	var send, wait time.Duration
	switch {
	case !ut.dnsStart.IsZero():
		phase, dns = "dns", dns+now.Sub(ut.dnsStart)
	case !ut.tcpStart.IsZero():
		phase, tcp = "connect", tcp+now.Sub(ut.tcpStart)
	case !ut.tlsStart.IsZero():
		phase, tlsd = "tls", tlsd+now.Sub(ut.tlsStart)
	case !ut.hasConn:
		// Nothing in flight and no connection: either the request never got
		// as far as dialling, or a dial/handshake failed and was recorded as
		// done. The last completed phase tells which.
		switch {
		case ut.tlsDur > 0:
			phase = "tls"
		case ut.tcpDur > 0 || ut.dialAddr != "":
			phase = "connect"
		case ut.dnsDur > 0:
			phase = "dns"
		}
	case ut.wroteReqAt.IsZero():
		phase, send = "send", now.Sub(ut.gotConnAt)
	case ut.firstByte.IsZero():
		phase, wait = "wait", now.Sub(ut.wroteReqAt)
		if ut.wroteReqAt.After(ut.gotConnAt) {
			send = ut.wroteReqAt.Sub(ut.gotConnAt)
		}
	default:
		phase = "read"
		if ut.wroteReqAt.After(ut.gotConnAt) {
			send = ut.wroteReqAt.Sub(ut.gotConnAt)
		}
		if ut.firstByte.After(ut.wroteReqAt) {
			wait = ut.firstByte.Sub(ut.wroteReqAt)
		}
	}
	if phase == "" {
		return "", nil, nil
	}
	t = &exchange.Timings{
		DNSMs: millis(dns), TCPMs: millis(tcp), TLSMs: millis(tlsd),
		SendMs: millis(send), WaitMs: millis(wait),
	}
	ci = &exchange.ConnInfo{ID: ut.connID, Reused: ut.reused, RemoteAddr: ut.remoteAddr}
	if ci.RemoteAddr == "" {
		ci.RemoteAddr = ut.dialAddr
	}
	ut.fillConn(ci, ut.tlsState, reqStart)
	if ci.RemoteAddr == "" && ci.DNSAddrs == nil && ci.TLSVersion == "" {
		ci = nil
	}
	return phase, t, ci
}

// Bounds on what one record keeps of a certificate, so a server presenting
// an unusually long chain or SAN list cannot bloat every exchange.
const (
	maxCertSANs  = 20
	maxCertChain = 8
	maxDNSAddrs  = 16
)

// fillCertInfo describes the presented chain: the leaf's subject, issuer,
// validity and SANs, and -- when the server sent intermediates too -- one
// subject/issuer pair per certificate, leaf first.
func fillCertInfo(ci *exchange.ConnInfo, chain []*x509.Certificate, now time.Time) {
	if len(chain) == 0 || chain[0] == nil {
		return
	}
	cert := chain[0]
	ci.CertSubject = certName(cert.Subject, cert.DNSNames)
	ci.CertIssuer = certName(cert.Issuer, nil)
	if now.IsZero() {
		now = time.Now()
	}
	days := int(math.Floor(cert.NotAfter.Sub(now).Hours() / 24))
	ci.CertDaysLeft = &days
	ci.CertNotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
	ci.CertNotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
	ci.CertSANs = nil
	ci.CertSANs = append(ci.CertSANs, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		ci.CertSANs = append(ci.CertSANs, ip.String())
	}
	if len(ci.CertSANs) > maxCertSANs {
		ci.CertSANs = append(ci.CertSANs[:maxCertSANs], fmt.Sprintf("…(+%d more)", len(ci.CertSANs)-maxCertSANs))
	}
	ci.CertChain = nil
	if len(chain) > 1 {
		for i, c := range chain {
			if i == maxCertChain || c == nil {
				break
			}
			ci.CertChain = append(ci.CertChain, exchange.CertRef{
				Subject: certName(c.Subject, c.DNSNames),
				Issuer:  certName(c.Issuer, nil),
			})
		}
	}
}

// certName is a certificate name's common name, falling back to the first
// DNS name (for a leaf) and then to its organization.
func certName(n pkix.Name, dnsNames []string) string {
	if n.CommonName != "" {
		return n.CommonName
	}
	if len(dnsNames) > 0 {
		return dnsNames[0]
	}
	if len(n.Organization) > 0 {
		return strings.Join(n.Organization, ", ")
	}
	return ""
}

// failedCertConn describes the chain a server presented when the exchange
// failed because that chain did not verify, so a missing intermediate or an
// untrusted root is visible on the failed exchange. It returns nil for any
// other failure.
func failedCertConn(err error, now time.Time) *exchange.ConnInfo {
	var cve *tls.CertificateVerificationError
	if !errors.As(err, &cve) || len(cve.UnverifiedCertificates) == 0 {
		return nil
	}
	ci := &exchange.ConnInfo{}
	fillCertInfo(ci, cve.UnverifiedCertificates, now)
	return ci
}

// mergeCertInfo copies the certificate fields of src into dst, for a failure
// whose connection details came from the trace and whose chain came from
// the verification error.
func mergeCertInfo(dst, src *exchange.ConnInfo) {
	dst.CertSubject, dst.CertIssuer, dst.CertDaysLeft = src.CertSubject, src.CertIssuer, src.CertDaysLeft
	dst.CertNotBefore, dst.CertNotAfter = src.CertNotBefore, src.CertNotAfter
	dst.CertSANs, dst.CertChain = src.CertSANs, src.CertChain
}
