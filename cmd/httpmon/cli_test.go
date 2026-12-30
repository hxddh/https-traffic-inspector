package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
)

// ---- cleanup ----

func TestCleanups_RunInReverseOrder(t *testing.T) {
	t.Cleanup(func() { cleanups = nil })
	cleanups = nil

	var order []string
	addCleanup(func() { order = append(order, "first") })
	addCleanup(func() { order = append(order, "second") })
	addCleanup(func() { order = append(order, "third") })
	runCleanups()

	want := []string{"third", "second", "first"}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Errorf("order = %v, want %v", order, want)
	}
}

func TestCleanups_DrainedAfterRun(t *testing.T) {
	t.Cleanup(func() { cleanups = nil })
	cleanups = nil

	calls := 0
	addCleanup(func() { calls++ })
	runCleanups()
	runCleanups() // a second call must not re-run anything

	if calls != 1 {
		t.Errorf("cleanup ran %d times, want 1", calls)
	}
}

// Regression: main() ended in os.Exit, so the deferred os.Remove of the CA
// bundle never ran and every invocation leaked a temp file.
func TestCleanups_RemovesCABundle(t *testing.T) {
	t.Cleanup(func() { cleanups = nil })
	cleanups = nil

	path, err := buildCABundle([]byte("-----BEGIN CERTIFICATE-----\n"))
	if err != nil {
		t.Fatal(err)
	}
	addCleanup(func() { os.Remove(path) }) //nolint:errcheck

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("CA bundle missing before cleanup: %v", err)
	}
	runCleanups()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		os.Remove(path) //nolint:errcheck
		t.Fatalf("CA bundle still present after cleanup (err=%v)", err)
	}
}

// ---- upstream TLS verification ----

func TestNewUpstreamClient_ConfigMatrix(t *testing.T) {
	for _, insecure := range []bool{false, true} {
		c := newUpstreamClient(insecure)
		tr, ok := c.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("transport is %T, want *http.Transport", c.Transport)
		}
		if got := tr.TLSClientConfig.InsecureSkipVerify; got != insecure {
			t.Errorf("InsecureSkipVerify = %v, want %v", got, insecure)
		}
	}
}

func TestUpstream_TLSVerifiedByDefault(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("secret")) //nolint:errcheck
	}))
	defer upstream.Close()

	saved := upstreamClient
	upstreamClient = newUpstreamClient(false)
	defer func() { upstreamClient = saved }()

	req, _ := http.NewRequest("GET", upstream.URL, nil)
	rr := httptest.NewRecorder()
	handleHTTP(rr, req)

	if rr.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 for an unverifiable upstream", rr.Code)
	}
	body := strings.ToLower(rr.Body.String())
	if !strings.Contains(body, "certificate") && !strings.Contains(body, "x509") {
		t.Errorf("body = %q, want a certificate error", rr.Body.String())
	}
}

func TestUpstream_InsecureFlagBypasses(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("secret")) //nolint:errcheck
	}))
	defer upstream.Close()

	saved := upstreamClient
	upstreamClient = newUpstreamClient(true)
	defer func() { upstreamClient = saved }()

	req, _ := http.NewRequest("GET", upstream.URL, nil)
	rr := httptest.NewRecorder()
	handleHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 with verification disabled", rr.Code)
	}
	if got := rr.Body.String(); got != "secret" {
		t.Errorf("body = %q, want %q", got, "secret")
	}
}

func TestIsTLSVerificationError(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()

	_, err := newUpstreamClient(false).Get(upstream.URL)
	if err == nil {
		t.Fatal("expected a verification failure")
	}
	if !isTLSVerificationError(err) {
		t.Errorf("isTLSVerificationError(%v) = false, want true", err)
	}

	if isTLSVerificationError(io.EOF) {
		t.Error("io.EOF classified as a TLS verification error")
	}
}

// ---- certificate SANs ----

func TestGenerateCert_IPHostUsesIPSAN(t *testing.T) {
	cert, err := generateCert("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := parseLeaf(cert)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames) != 0 {
		t.Errorf("DNSNames = %v, want none for an IP host", leaf.DNSNames)
	}
	if len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != "127.0.0.1" {
		t.Errorf("IPAddresses = %v, want [127.0.0.1]", leaf.IPAddresses)
	}
}

func TestGenerateCert_DNSHostHasNoIPSAN(t *testing.T) {
	cert, err := generateCert("san.test.local")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := parseLeaf(cert)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.IPAddresses) != 0 {
		t.Errorf("IPAddresses = %v, want none for a DNS host", leaf.IPAddresses)
	}
	// The old template also emitted a useless "*.<host>" entry.
	want := []string{"san.test.local"}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != want[0] {
		t.Errorf("DNSNames = %v, want %v", leaf.DNSNames, want)
	}
}

func parseLeaf(cert *tls.Certificate) (*x509.Certificate, error) {
	return x509.ParseCertificate(cert.Certificate[0])
}

// ---- body limits ----

func TestTruncateForDisplay_MarksTruncation(t *testing.T) {
	saved := displayMaxBody
	displayMaxBody = 10
	defer func() { displayMaxBody = saved }()

	got := truncateForDisplay(bodyView{Text: strings.Repeat("a", 50)})
	if !strings.HasSuffix(got, truncationMarker) {
		t.Errorf("got %q, want the truncation marker appended", got)
	}
	if !strings.HasPrefix(got, strings.Repeat("a", 10)) {
		t.Errorf("got %q, want the first 10 bytes kept", got)
	}
}

func TestTruncateForDisplay_ShortBodyUnchanged(t *testing.T) {
	saved := displayMaxBody
	displayMaxBody = 100
	defer func() { displayMaxBody = saved }()

	if got := truncateForDisplay(bodyView{Text: "short"}); got != "short" {
		t.Errorf("got %q, want %q", got, "short")
	}
}

// Cutting at a fixed byte offset must not split a multi-byte rune.
func TestTruncateForDisplay_RuneBoundary(t *testing.T) {
	saved := displayMaxBody
	defer func() { displayMaxBody = saved }()

	body := strings.Repeat("日", 40) // 3 bytes each
	for _, limit := range []int{10, 11, 12, 13} {
		displayMaxBody = limit
		got := truncateForDisplay(bodyView{Text: body})
		if strings.ToValidUTF8(got, "") != got {
			t.Errorf("limit %d produced invalid UTF-8: %q", limit, got)
		}
	}
}

func TestRenderBody_RespectsCaptureLimit(t *testing.T) {
	savedCapture, savedDisplay := captureMaxBody, displayMaxBody
	savedRecord := recordMode
	captureMaxBody, displayMaxBody, recordMode = 64, 10, true
	defer func() {
		captureMaxBody, displayMaxBody, recordMode = savedCapture, savedDisplay, savedRecord
	}()

	h := http.Header{}
	h.Set("Content-Type", "application/json")
	body := io.NopCloser(strings.NewReader(strings.Repeat("x", 500)))

	got := collectBody(&body, h)
	if len(got.Text) != 64 {
		t.Errorf("len = %d, want 64 (captureMaxBody), not the display limit", len(got.Text))
	}
	if !got.Truncated {
		t.Error("Truncated = false, want true for a body cut at the capture limit")
	}
}

// Regression: a plain body cut off at exactly the peek limit used to look
// complete, so truncateForDisplay added no marker and the output was silently
// short. Reproduces what v1.1.0 shipped.
func TestRenderBody_UncompressedOverflowIsMarked(t *testing.T) {
	savedDisplay, savedCapture := displayMaxBody, captureMaxBody
	savedRecord := recordMode
	displayMaxBody, captureMaxBody, recordMode = 100, 1<<20, false
	defer func() {
		displayMaxBody, captureMaxBody = savedDisplay, savedCapture
		recordMode = savedRecord
	}()

	h := http.Header{}
	h.Set("Content-Type", "application/json")
	body := io.NopCloser(strings.NewReader(strings.Repeat("x", 5000)))

	v := collectBody(&body, h)
	if !v.Truncated {
		t.Fatal("Truncated = false for a 5000-byte body peeked at 100")
	}
	shown := truncateForDisplay(v)
	if !strings.HasSuffix(shown, truncationMarker) {
		t.Errorf("displayed body %q lacks the truncation marker", shown[max(0, len(shown)-40):])
	}
}

// A body that exactly fills the limit is complete, not truncated.
func TestRenderBody_ExactFitNotMarked(t *testing.T) {
	savedDisplay, savedRecord := displayMaxBody, recordMode
	displayMaxBody, recordMode = 100, false
	defer func() { displayMaxBody, recordMode = savedDisplay, savedRecord }()

	h := http.Header{}
	h.Set("Content-Type", "application/json")
	body := io.NopCloser(strings.NewReader(strings.Repeat("x", 100)))

	v := collectBody(&body, h)
	if v.Truncated {
		t.Error("Truncated = true for a body that exactly fills the limit")
	}
	if got := truncateForDisplay(v); strings.Contains(got, "truncated") {
		t.Errorf("got %q, want no truncation marker", got)
	}
}

// The verbatim capture must stay marker-free so recordings and HAR entries are
// not polluted, and replay comparison is not thrown off.
func TestRenderBody_CaptureTextHasNoMarker(t *testing.T) {
	savedDisplay, savedCapture, savedRecord := displayMaxBody, captureMaxBody, recordMode
	displayMaxBody, captureMaxBody, recordMode = 10, 50, true
	defer func() {
		displayMaxBody, captureMaxBody, recordMode = savedDisplay, savedCapture, savedRecord
	}()

	h := http.Header{}
	h.Set("Content-Type", "application/json")
	body := io.NopCloser(strings.NewReader(strings.Repeat("y", 500)))

	v := collectBody(&body, h)
	if strings.Contains(v.Text, "truncated") {
		t.Errorf("captured text contains a display marker: %q", v.Text)
	}
	if len(v.Text) != 50 {
		t.Errorf("len = %d, want 50", len(v.Text))
	}
}

// ---- replay ----

func writeRecording(t *testing.T, exchanges ...recordedExchange) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "rec-*.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, ex := range exchanges {
		if err := enc.Encode(ex.v3()); err != nil {
			t.Fatal(err)
		}
	}
	return f.Name()
}

func TestReplay_FailOnDiffStatusMismatch(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("boom")) //nolint:errcheck
	}))
	defer target.Close()

	path := writeRecording(t, recordedExchange{
		ID: 1, Method: "GET", URL: target.URL + "/health",
		Status: 200, StatusText: "200 OK", RespBody: "ok",
	})

	if code := replayFile(path, "", 0, 0, false); code != 0 {
		t.Errorf("without --replay-fail-on-diff: code = %d, want 0", code)
	}
	if code := replayFile(path, "", 0, 0, true); code != 2 {
		t.Errorf("with --replay-fail-on-diff: code = %d, want 2", code)
	}
}

func TestReplay_FailOnDiffCleanRun(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok")) //nolint:errcheck
	}))
	defer target.Close()

	path := writeRecording(t, recordedExchange{
		ID: 1, Method: "GET", URL: target.URL + "/health",
		Status: 200, StatusText: "200 OK", RespBody: "ok",
	})

	if code := replayFile(path, "", 0, 0, true); code != 0 {
		t.Errorf("code = %d, want 0 when nothing differs", code)
	}
}

// Recordings store decoded bodies, so a compressed replay response must be
// decompressed before comparison — otherwise every compressed endpoint reports
// a spurious diff on every replay.
func TestReplay_CompressedResponseComparesDecoded(t *testing.T) {
	const payload = `{"login":"octocat"}`
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		bw := brotli.NewWriter(&buf)
		bw.Write([]byte(payload)) //nolint:errcheck
		bw.Close()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "br")
		w.Write(buf.Bytes()) //nolint:errcheck
	}))
	defer target.Close()

	path := writeRecording(t, recordedExchange{
		ID: 1, Method: "GET", URL: target.URL + "/user",
		Status: 200, StatusText: "200 OK",
		RespBody: payload, // as stored by --record: already decoded
	})

	if code := replayFile(path, "", 0, 0, true); code != 0 {
		t.Errorf("code = %d, want 0: a matching compressed body must not count as a diff", code)
	}
}

func TestDecodeContent(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write([]byte("hello")) //nolint:errcheck
	gz.Close()

	h := http.Header{}
	h.Set("Content-Encoding", "gzip")
	if got := string(must(decodeContent(h.Get("Content-Encoding"), buf.Bytes(), false))); got != "hello" {
		t.Errorf("got %q, want %q", got, "hello")
	}

	// Undecodable payloads fall back to a raw comparison rather than erroring.
	plain := http.Header{}
	if got := string(must(decodeContent(plain.Get("Content-Encoding"), []byte("raw"), false))); got != "raw" {
		t.Errorf("got %q, want %q", got, "raw")
	}
	h.Set("Content-Encoding", "snappy")
	if got := string(must(decodeContent(h.Get("Content-Encoding"), []byte("raw"), false))); got != "raw" {
		t.Errorf("got %q, want %q for an unsupported encoding", got, "raw")
	}
}

// A parse failure (exit 1) must stay distinguishable from a diff (exit 2).
func TestReplay_ParseErrorOutranksDiff(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "bad-*.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("{not json}\n") //nolint:errcheck
	f.Close()

	if code := replayFile(f.Name(), "", 0, 0, true); code != 1 {
		t.Errorf("code = %d, want 1 for a malformed recording", code)
	}
}

func TestReplay_JSONOutput(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte("changed")) //nolint:errcheck
	}))
	defer target.Close()

	path := writeRecording(t, recordedExchange{
		ID: 7, Method: "GET", URL: target.URL + "/thing",
		Status: 200, StatusText: "200 OK", RespBody: "original",
	})

	savedMode, savedEnc := jsonMode, jsonEnc
	var out bytes.Buffer
	jsonMode = true
	jsonEnc = json.NewEncoder(&out)
	defer func() { jsonMode, jsonEnc = savedMode, savedEnc }()

	replayFile(path, "", 0, 0, false)

	var res replayResult
	line := strings.TrimSpace(out.String())
	if err := json.Unmarshal([]byte(line), &res); err != nil {
		t.Fatalf("unmarshal %q: %v", line, err)
	}
	if res.ID != 7 || res.RecordedStatus != 200 || res.ActualStatus != 201 {
		t.Errorf("res = %+v, want id=7 recorded=200 actual=201", res)
	}
	if res.StatusMatch || res.BodyMatch {
		t.Errorf("res = %+v, want both comparisons to report a difference", res)
	}
	if !res.Differs() {
		t.Error("Differs() = false, want true")
	}
}

// ---- version ----

func TestVersion_DefaultAndHARCreator(t *testing.T) {
	if version == "" {
		t.Fatal("version must never be empty")
	}

	path := t.TempDir() + "/out.har"
	if err := writeHARForTest(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var hf harFile
	if err := json.Unmarshal(data, &hf); err != nil {
		t.Fatal(err)
	}
	if hf.Log.Creator.Version != version {
		t.Errorf("creator.version = %q, want %q", hf.Log.Creator.Version, version)
	}
	if hf.Log.Creator.Name != "httpmon" {
		t.Errorf("creator.name = %q, want httpmon", hf.Log.Creator.Name)
	}
}

// ---- CONNECT tunnel framing ----

type trackingListener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, c)
		l.mu.Unlock()
	}
	return c, err
}

func (l *trackingListener) closeAccepted() {
	l.mu.Lock()
	conns := l.conns
	l.conns = nil
	l.mu.Unlock()
	for _, c := range conns {
		c.Close() //nolint:errcheck
	}
}

// startTestProxy runs the real proxy handler on a loopback listener.
func startTestProxy(t *testing.T) string {
	t.Helper()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &trackingListener{Listener: rawLn}
	var (
		mu     sync.Mutex
		closed bool
		wg     sync.WaitGroup
	)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			if closed {
				mu.Unlock()
				return
			}
			wg.Add(1)
			mu.Unlock()
			defer wg.Done()
			if r.Method == http.MethodConnect {
				handleConnect(w, r)
			} else {
				handleHTTP(w, r)
			}
		}),
		ReadHeaderTimeout: 30 * time.Second,
		ConnContext:       withClientConn,
	}
	go srv.Serve(ln) //nolint:errcheck
	t.Cleanup(func() {
		srv.Close() //nolint:errcheck
		ln.closeAccepted()
		mu.Lock()
		closed = true
		mu.Unlock()
		wg.Wait()
	})
	return ln.Addr().String()
}

// Regression: the tunnel response was written through ResponseWriter, so
// net/http appended Date and Transfer-Encoding: chunked. RFC 9110 §9.3.6
// forbids body framing on a 2xx CONNECT response, and clients that honour it
// wait for a terminating chunk that never arrives.
func TestHandleConnect_TunnelResponseHasNoFraming(t *testing.T) {
	proxyAddr := startTestProxy(t)

	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck

	fmt.Fprintf(conn, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")

	br := bufio.NewReader(conn)
	var headers []string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("reading tunnel response: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		headers = append(headers, line)
	}

	if len(headers) == 0 || !strings.Contains(headers[0], "200") {
		t.Fatalf("status line = %q, want a 2xx", headers)
	}
	for _, h := range headers[1:] {
		name := strings.ToLower(strings.SplitN(h, ":", 2)[0])
		if name == "transfer-encoding" || name == "content-length" {
			t.Errorf("tunnel response carries framing header %q", h)
		}
	}
}

// Regression: when the transport transparently gunzipped a response it dropped
// Content-Length, so Response.Write delimited the body by closing the
// connection -- but the CONNECT loop keeps the tunnel open, leaving the client
// blocked until its own timeout. Reproduces the hang seen against a real host.
func TestHandleConnect_UnknownLengthResponseIsFramed(t *testing.T) {
	const payload = `{"framing":"gzip"}`

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		zw.Write([]byte(payload)) //nolint:errcheck
		zw.Close()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", fmt.Sprint(b.Len()))
		w.Write(b.Bytes()) //nolint:errcheck
	}))
	defer upstream.Close()

	savedClient := upstreamClient
	upstreamClient = newUpstreamClient(true) // upstream is self-signed
	defer func() { upstreamClient = savedClient }()

	proxyAddr := startTestProxy(t)
	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
			// Send no Accept-Encoding: the body must still arrive as the
			// server sent it, gzip and all, and properly framed.
			DisableCompression: true,
		},
	}

	resp, err := client.Get(upstream.URL + "/data")
	if err != nil {
		t.Fatalf("request through the tunnel failed (a timeout here is the hang): %v", err)
	}
	defer resp.Body.Close()

	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading body: %v", err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(got))
	if err != nil {
		t.Fatalf("body is not the gzip stream the server sent: %v (%q)", err, got)
	}
	plain, _ := io.ReadAll(zr)
	if string(plain) != payload {
		t.Errorf("body = %q, want %q", plain, payload)
	}
	if resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 {
		t.Error("response reached the client with no length and no chunked framing")
	}
}

func TestBodyAllowedForStatus(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   bool
	}{
		{100, false}, {101, false}, {199, false},
		{200, true}, {201, true}, {404, true}, {500, true},
		{204, false}, {304, false},
	} {
		if got := bodyAllowedForStatus(tc.status); got != tc.want {
			t.Errorf("bodyAllowedForStatus(%d) = %v, want %v", tc.status, got, tc.want)
		}
	}
}

// Regression: --insecure-upstream was assigned after the replay branch had
// already returned, and the replay client always verified certificates, so a
// recording captured from a self-signed or internal-CA host could never be
// replayed.
func TestReplay_HonoursInsecureUpstream(t *testing.T) {
	const payload = "ok"
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(payload)) //nolint:errcheck
	}))
	defer target.Close()

	path := writeRecording(t, recordedExchange{
		ID: 1, Method: "GET", URL: target.URL + "/thing",
		Status: 200, StatusText: "200 OK", RespBody: payload,
	})

	saved := insecureUpstream
	defer func() { insecureUpstream = saved }()

	insecureUpstream = false
	if code := replayFile(path, "", 0, 0, true); code != 2 {
		t.Errorf("code = %d, want 2: an unverifiable host must count as a difference", code)
	}

	insecureUpstream = true
	if code := replayFile(path, "", 0, 0, true); code != 0 {
		t.Errorf("code = %d, want 0 with --insecure-upstream", code)
	}
}

// collectBody drains a body through the sampler and returns the resulting view,
// mirroring what the proxy does while forwarding.
func collectBody(bodyp *io.ReadCloser, h http.Header) bodyView {
	var got bodyView
	sampleBody(bodyp, h, -1, func(v bodyView) { got = v })
	if *bodyp != nil {
		io.Copy(io.Discard, *bodyp) //nolint:errcheck
		(*bodyp).Close()            //nolint:errcheck
	}
	return got
}

// ---- upstream proxy ----

// httpmon's own upstream transport had no Proxy set, so HTTP(S)_PROXY was
// ignored and it could not run behind an egress proxy -- exactly the
// environment where traffic inspection is most needed.
func TestNewUpstreamClient_UsesEnvironmentProxy(t *testing.T) {
	saved := upstreamProxy
	upstreamProxy = nil
	defer func() { upstreamProxy = saved }()

	tr, ok := newUpstreamClient(false).Transport.(*http.Transport)
	if !ok {
		t.Fatal("transport is not *http.Transport")
	}
	if tr.Proxy == nil {
		t.Fatal("Proxy is nil: HTTP(S)_PROXY would be ignored")
	}

	// http.ProxyFromEnvironment caches the environment in a sync.Once, so the
	// assertion is that the transport defers to it rather than what it returns.
	req, _ := http.NewRequest("GET", "https://example.com/", nil)
	got, err := tr.Proxy(req)
	if err != nil {
		t.Fatal(err)
	}
	want, err := http.ProxyFromEnvironment(req)
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case got == nil && want == nil:
	case got == nil || want == nil:
		t.Errorf("proxy = %v, want %v", got, want)
	case got.String() != want.String():
		t.Errorf("proxy = %v, want %v", got, want)
	}
}

func TestNewUpstreamClient_ExplicitProxyOverridesEnvironment(t *testing.T) {
	saved := upstreamProxy
	defer func() { upstreamProxy = saved }()

	explicit, err := url.Parse("http://explicit.test.local:8888")
	if err != nil {
		t.Fatal(err)
	}
	upstreamProxy = explicit

	tr, ok := newUpstreamClient(false).Transport.(*http.Transport)
	if !ok {
		t.Fatal("transport is not *http.Transport")
	}
	t.Setenv("HTTPS_PROXY", "http://env.test.local:3128")
	req, _ := http.NewRequest("GET", "https://example.com/", nil)
	u, err := tr.Proxy(req)
	if err != nil {
		t.Fatal(err)
	}
	if u == nil || u.Host != "explicit.test.local:8888" {
		t.Errorf("proxy = %v, want the explicit --upstream-proxy value", u)
	}
}

// ---- subprocess environment ----

// Regression: the inherited no-proxy list was passed straight through, so any
// host named in it bypassed httpmon and its traffic went uncaptured with no
// indication. Measured against a live host: 0 requests captured for a domain
// in NO_PROXY, 1 for one that was not.
func TestSubprocessEnv_ClearsNoProxy(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"NO_PROXY=proxy.golang.org,pypi.org",
		"no_proxy=proxy.golang.org,pypi.org",
	}
	env := subprocessEnv(base, "http://localhost:8080", "/tmp/ca.crt")

	// Later entries win in os/exec, so check the effective value of each key.
	effective := map[string]string{}
	for _, kv := range env {
		if i := strings.IndexByte(kv, '='); i > 0 {
			effective[kv[:i]] = kv[i+1:]
		}
	}
	for _, k := range []string{"NO_PROXY", "no_proxy"} {
		if v, ok := effective[k]; !ok || v != "" {
			t.Errorf("%s = %q (present=%v), want empty so nothing bypasses httpmon", k, v, ok)
		}
	}
	if effective["HTTPS_PROXY"] != "http://localhost:8080" {
		t.Errorf("HTTPS_PROXY = %q", effective["HTTPS_PROXY"])
	}
	if effective["PATH"] != "/usr/bin" {
		t.Errorf("PATH = %q, want the inherited value preserved", effective["PATH"])
	}
}

// Regression: git and Node were not wired up. git's libcurl ignores
// SSL_CERT_FILE and failed verification; Node's built-in fetch ignores the
// proxy variables and bypassed httpmon entirely, capturing nothing. Inherited
// values must be overridden too, or they point at a bundle without httpmon's CA.
func TestSubprocessEnv_InjectsCABundleForEachTool(t *testing.T) {
	base := []string{
		"GIT_SSL_CAINFO=/etc/corp-ca.pem",
		"CURL_CA_BUNDLE=/etc/corp-ca.pem",
		"AWS_CA_BUNDLE=/etc/corp-ca.pem",
	}
	env := subprocessEnv(base, "http://localhost:1", "/tmp/ca.crt")

	// Later entries win in os/exec, so check the effective value of each key.
	effective := map[string]string{}
	for _, kv := range env {
		if i := strings.IndexByte(kv, '='); i > 0 {
			effective[kv[:i]] = kv[i+1:]
		}
	}
	for _, k := range []string{
		"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "PIP_CERT", "AWS_CA_BUNDLE",
		"NODE_EXTRA_CA_CERTS", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO",
		"CARGO_HTTP_CAINFO", "DENO_CERT",
	} {
		if effective[k] != "/tmp/ca.crt" {
			t.Errorf("%s = %q, want the httpmon CA bundle", k, effective[k])
		}
	}
	if effective["NODE_USE_ENV_PROXY"] != "1" {
		t.Errorf("NODE_USE_ENV_PROXY = %q, want 1 so Node's fetch uses the proxy", effective["NODE_USE_ENV_PROXY"])
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for host, want := range map[string]bool{
		"127.0.0.1": true,
		"127.0.0.5": true,
		"::1":       true,
		"localhost": true,
		"LOCALHOST": true,
		"0.0.0.0":   false,
		"::":        false,
		"":          false,
		"192.0.2.1": false,
		"example":   false,
	} {
		if got := isLoopbackHost(host); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// A wildcard bind cannot be dialled, and "localhost" may resolve to ::1 while
// the listener is IPv4-only, so the wrapped command gets a literal address.
func TestProxyDialHost(t *testing.T) {
	for listen, want := range map[string]string{
		"127.0.0.1": "127.0.0.1",
		"localhost": "127.0.0.1",
		"":          "127.0.0.1",
		"0.0.0.0":   "127.0.0.1",
		"::":        "::1",
		"::1":       "::1",
		"192.0.2.7": "192.0.2.7",
	} {
		if got := proxyDialHost(listen); got != want {
			t.Errorf("proxyDialHost(%q) = %q, want %q", listen, got, want)
		}
	}
}

// syncBuffer is a bytes.Buffer safe for the concurrent writes emitText makes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// Regression: response headers and bodies printed without a request number,
// one fmt.Printf per line, so with concurrent requests neither could be matched
// to its request. Every block now names its request and is written whole.
func TestTextOutput_ConcurrentResponsesAreAttributable(t *testing.T) {
	const n = 8
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Stagger replies so completion order differs from request order.
		id := strings.TrimPrefix(r.URL.Path, "/")
		if id == "1" || id == "3" {
			time.Sleep(100 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "body-for-%s", id)
	}))
	defer upstream.Close()

	out := &syncBuffer{}
	savedOut := textOut
	textOut = out
	defer func() { textOut = savedOut }()

	proxyURL, err := url.Parse("http://" + startTestProxy(t))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	var wg sync.WaitGroup
	for i := 1; i <= n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := client.Get(fmt.Sprintf("%s/%d", upstream.URL, i))
			if err != nil {
				t.Errorf("request %d: %v", i, err)
				return
			}
			io.Copy(io.Discard, resp.Body) //nolint:errcheck
			resp.Body.Close()              //nolint:errcheck
		}(i)
	}
	wg.Wait()

	// Map each request number to the URL path it was assigned.
	text := out.String()
	pathOf := map[string]string{}
	reqRe := regexp.MustCompile(`=== REQUEST #(\d+) ===\nTime: [^\n]*\nGET http://[^/]+/(\d+) `)
	for _, m := range reqRe.FindAllStringSubmatch(text, -1) {
		pathOf[m[1]] = m[2]
	}
	if len(pathOf) != n {
		t.Fatalf("found %d intact request blocks, want %d; output:\n%s", len(pathOf), n, text)
	}

	bodyRe := regexp.MustCompile(`--- RESPONSE #(\d+) body ---\n│ body-for-(\d+)\n`)
	bodies := bodyRe.FindAllStringSubmatch(text, -1)
	if len(bodies) != n {
		t.Fatalf("found %d intact response body blocks, want %d; output:\n%s", len(bodies), n, text)
	}
	for _, m := range bodies {
		if pathOf[m[1]] != m[2] {
			t.Errorf("RESPONSE #%s carries the body for /%s, but request #%s was /%s", m[1], m[2], m[1], pathOf[m[1]])
		}
	}
	if got := strings.Count(text, "=== RESPONSE #"); got != n {
		t.Errorf("found %d numbered response headers, want %d", got, n)
	}
}
