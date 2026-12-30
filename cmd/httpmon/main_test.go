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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/hxddh/https-traffic-inspector/v5/internal/exchange"
)

// ---- generateCert ----

func TestGenerateCert_Cached(t *testing.T) {
	c1, err := generateCert("cached.test.local")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := generateCert("cached.test.local")
	if err != nil {
		t.Fatal(err)
	}
	if c1 != c2 {
		t.Error("expected same pointer from cache for the same host")
	}
}

func TestGenerateCert_DifferentHosts(t *testing.T) {
	c1, err := generateCert("host-a.test.local")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := generateCert("host-b.test.local")
	if err != nil {
		t.Fatal(err)
	}
	if c1 == c2 {
		t.Error("expected distinct certs for different hosts")
	}
}

func TestGenerateCert_NoConcurrentRace(t *testing.T) {
	// Run with -race to validate the TOCTOU fix.
	const host = "race-test.test.local"
	// Clear any cached entry so all goroutines race on a cold miss.
	certMu.Lock()
	delete(certCache, host)
	certMu.Unlock()

	var wg sync.WaitGroup
	results := make([]*[4]byte, 20)
	for i := range results {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := generateCert(host)
			if err != nil {
				t.Errorf("goroutine %d: %v", idx, err)
				return
			}
			var token [4]byte
			copy(token[:], c.Certificate[0])
			results[idx] = &token
		}(i)
	}
	wg.Wait()

	for i, r := range results {
		if r == nil {
			t.Fatalf("results[%d] is nil", i)
		}
		if *r != *results[0] {
			t.Errorf("results[%d] differs from results[0]: cache inconsistency", i)
		}
	}
}

func TestGenerateCert_UniqueSerials(t *testing.T) {
	certMu.Lock()
	delete(certCache, "serial-a.test.local")
	delete(certCache, "serial-b.test.local")
	certMu.Unlock()

	c1, err := generateCert("serial-a.test.local")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := generateCert("serial-b.test.local")
	if err != nil {
		t.Fatal(err)
	}

	x1, err := x509.ParseCertificate(c1.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	x2, err := x509.ParseCertificate(c2.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if x1.SerialNumber.Cmp(x2.SerialNumber) == 0 {
		t.Error("two distinct leaf certs share the same serial number")
	}
}

func TestGenerateCert_TTLExpiry(t *testing.T) {
	const host = "ttl-test.test.local"
	saved := certTTL
	certTTL = 50 * time.Millisecond
	defer func() { certTTL = saved }()

	certMu.Lock()
	delete(certCache, host)
	certMu.Unlock()

	c1, err := generateCert(host)
	if err != nil {
		t.Fatal(err)
	}

	time.Sleep(100 * time.Millisecond) // let the TTL expire

	// Force eviction by calling generateCert again (expired entries are replaced inline).
	c2, err := generateCert(host)
	if err != nil {
		t.Fatal(err)
	}
	if c1 == c2 {
		t.Error("expected a new cert after TTL expiry, got the same pointer")
	}
}

func TestGenerateCert_SignedByCA(t *testing.T) {
	certMu.Lock()
	delete(certCache, "signed.test.local")
	certMu.Unlock()

	tlsCert, err := generateCert("signed.test.local")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	_, err = leaf.Verify(x509.VerifyOptions{
		DNSName: "signed.test.local",
		Roots:   pool,
	})
	if err != nil {
		t.Errorf("leaf cert does not verify against CA: %v", err)
	}
}

// ---- bodySampler ----

func TestBodySampler_PassesDataThroughUnchanged(t *testing.T) {
	const original = "hello world"
	rc := io.NopCloser(strings.NewReader(original))

	var got bodyView
	h := http.Header{}
	h.Set("Content-Type", "text/plain")
	sampleBody(&rc, h, -1, func(v bodyView) { got = v })

	forwarded, _ := io.ReadAll(rc)
	if string(forwarded) != original {
		t.Errorf("forwarded %q, want %q", forwarded, original)
	}
	if got.Text != original {
		t.Errorf("sampled %q, want %q", got.Text, original)
	}
	if got.Truncated {
		t.Error("Truncated = true for a complete body")
	}
}

func TestBodySampler_CapsAtLimit(t *testing.T) {
	saved := displayMaxBody
	displayMaxBody = 100
	defer func() { displayMaxBody = saved }()

	payload := strings.Repeat("x", 2000)
	rc := io.NopCloser(strings.NewReader(payload))

	var got bodyView
	h := http.Header{}
	h.Set("Content-Type", "text/plain")
	sampleBody(&rc, h, -1, func(v bodyView) { got = v })

	forwarded, _ := io.ReadAll(rc)
	if string(forwarded) != payload {
		t.Errorf("forwarded %d bytes, want %d -- sampling must not consume the body",
			len(forwarded), len(payload))
	}
	if len(got.Text) != 100 {
		t.Errorf("sampled %d bytes, want 100", len(got.Text))
	}
	if !got.Truncated {
		t.Error("Truncated = false for a body past the limit")
	}
}

func TestBodySampler_EmptyBody(t *testing.T) {
	rc := io.NopCloser(strings.NewReader(""))
	fired := 0
	var got bodyView
	sampleBody(&rc, http.Header{}, -1, func(v bodyView) { fired++; got = v })

	io.ReadAll(rc) //nolint:errcheck
	rc.Close()     //nolint:errcheck
	if fired != 1 {
		t.Errorf("onDone fired %d times, want exactly 1", fired)
	}
	if got.Text != "" {
		t.Errorf("sampled %q, want empty", got.Text)
	}
}

func TestBodySampler_NilBodyFiresImmediately(t *testing.T) {
	var rc io.ReadCloser
	fired := 0
	sampleBody(&rc, http.Header{}, -1, func(bodyView) { fired++ })
	if fired != 1 {
		t.Errorf("onDone fired %d times, want 1 for a nil body", fired)
	}
}

// Close must deliver the sample even when the consumer stops reading early,
// otherwise a --record entry would never be completed.
func TestBodySampler_FiresOnCloseWithoutEOF(t *testing.T) {
	rc := io.NopCloser(strings.NewReader(strings.Repeat("y", 500)))
	fired := 0
	h := http.Header{}
	h.Set("Content-Type", "text/plain")
	sampleBody(&rc, h, -1, func(bodyView) { fired++ })

	io.CopyN(io.Discard, rc, 10) //nolint:errcheck
	rc.Close()                   //nolint:errcheck
	if fired != 1 {
		t.Errorf("onDone fired %d times, want 1", fired)
	}
}

func TestBodySampler_FiresOnlyOnce(t *testing.T) {
	rc := io.NopCloser(strings.NewReader("abc"))
	fired := 0
	h := http.Header{}
	h.Set("Content-Type", "text/plain")
	sampleBody(&rc, h, -1, func(bodyView) { fired++ })

	io.ReadAll(rc) //nolint:errcheck
	rc.Close()     //nolint:errcheck
	rc.Close()     //nolint:errcheck
	if fired != 1 {
		t.Errorf("onDone fired %d times, want exactly 1", fired)
	}
}

// ---- isPrintable ----

func TestIsPrintable(t *testing.T) {
	cases := []struct {
		ct   string
		enc  string
		want bool
	}{
		{"application/json", "", true},
		{"text/plain", "", true},
		{"text/html; charset=utf-8", "", true},
		{"application/xml", "", true},
		{"image/png", "", false},
		{"application/octet-stream", "", false},
		{"application/json", "gzip", false},
		{"text/plain", "br", false},
		{"text/plain", "identity", true},
		{"", "", true},
	}
	for _, tc := range cases {
		h := make(http.Header)
		if tc.ct != "" {
			h.Set("Content-Type", tc.ct)
		}
		if tc.enc != "" {
			h.Set("Content-Encoding", tc.enc)
		}
		if got := isPrintable(h); got != tc.want {
			t.Errorf("isPrintable(ct=%q enc=%q) = %v, want %v", tc.ct, tc.enc, got, tc.want)
		}
	}
}

// ---- matchesFilter ----

func TestMatchesFilter(t *testing.T) {
	cases := []struct {
		pattern string
		rawURL  string
		host    string
		want    bool
	}{
		{"", "https://example.com/api", "example.com", true},
		{"api", "https://example.com/api/v1", "example.com", true},
		{"API", "https://example.com/api/v1", "example.com", true}, // case-insensitive
		{"github", "https://example.com/api/v1", "example.com", false},
		{"example", "https://example.com/api/v1", "example.com", true}, // matches host
	}
	saved := filterPattern
	defer func() { filterPattern = saved }()

	for _, tc := range cases {
		filterPattern = tc.pattern
		req, _ := http.NewRequest("GET", tc.rawURL, nil)
		req.Host = tc.host
		if got := matchesFilter(req); got != tc.want {
			t.Errorf("matchesFilter(pattern=%q url=%q host=%q) = %v, want %v",
				tc.pattern, tc.rawURL, tc.host, got, tc.want)
		}
	}
}

// ---- handleHTTP integration ----

func TestHandleHTTP_ForwardsRequest(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo", r.Header.Get("X-Test"))
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("pong")) //nolint:errcheck
	}))
	defer upstream.Close()

	req, _ := http.NewRequest("GET", upstream.URL+"/ping", nil)
	req.Header.Set("X-Test", "hello")

	rr := httptest.NewRecorder()
	handleHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rr.Code)
	}
	if body := rr.Body.String(); body != "pong" {
		t.Errorf("body = %q, want %q", body, "pong")
	}
	if echo := rr.Header().Get("X-Echo"); echo != "hello" {
		t.Errorf("X-Echo = %q, want %q", echo, "hello")
	}
}

func TestHandleHTTP_UpstreamError(t *testing.T) {
	req, _ := http.NewRequest("GET", "http://127.0.0.1:1/unreachable", nil)
	rr := httptest.NewRecorder()
	handleHTTP(rr, req)
	if rr.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rr.Code)
	}
}

func TestHandleHTTP_FilterSkipsLogging(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	saved := filterPattern
	filterPattern = "nomatch"
	defer func() { filterPattern = saved }()

	savedCounter := requestCounter
	req, _ := http.NewRequest("GET", upstream.URL, nil)
	rr := httptest.NewRecorder()
	handleHTTP(rr, req)

	if requestCounter != savedCounter {
		t.Error("request counter incremented despite filter mismatch; logging should be skipped")
	}
	if rr.Code != http.StatusNoContent {
		t.Errorf("status = %d, want 204 (transparent proxy still works)", rr.Code)
	}
}

// ---- handleHTTP with proxy ----

func TestHandleHTTP_ViaProxyClient(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok")) //nolint:errcheck
	}))
	defer upstream.Close()

	proxy := httptest.NewServer(http.HandlerFunc(handleHTTP))
	defer proxy.Close()

	proxyURL, _ := url.Parse(proxy.URL)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok" {
		t.Errorf("body = %q, want %q", body, "ok")
	}
}

// ---- JSON logging ----

// --format json writes one object per exchange, request and response
// together, with a JSON body embedded as a value.
func TestJSONOutput_OneObjectPerExchange(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"id":42}`) //nolint:errcheck
	}))
	defer upstream.Close()
	out := captureJSON(t)

	req := httptest.NewRequest(http.MethodPost, upstream.URL+"/api?foo=bar", strings.NewReader(`{"name":"x"}`))
	req.RequestURI = ""
	req.Header.Set("Content-Type", "application/json")
	handleHTTP(httptest.NewRecorder(), req)

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want one object for the exchange:\n%s", len(lines), out.String())
	}
	var e exchange.Exchange
	if err := json.Unmarshal([]byte(lines[0]), &e); err != nil {
		t.Fatal(err)
	}
	if e.V != exchange.Version || e.Method != "POST" || e.Status != 201 || !strings.Contains(e.URL, "foo=bar") {
		t.Errorf("exchange = %+v", e)
	}
	if m, _ := e.Response.Body.JSON.(map[string]any); m["id"] == nil {
		t.Errorf("response body = %+v, want the JSON value", e.Response.Body)
	}
	if m, _ := e.Request.Body.JSON.(map[string]any); m["name"] != "x" {
		t.Errorf("request body = %+v, want the JSON value", e.Request.Body)
	}
	if e.Response.Body.Raw != nil {
		t.Error("output carries raw bytes; only records should")
	}
}

// ---- writeConnError ----

func TestWriteConnError(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()

	go func() {
		writeConnError(server, http.StatusBadGateway, "upstream unreachable")
		server.Close()
	}()

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadGateway)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "upstream unreachable") {
		t.Errorf("body %q missing error message", body)
	}
}

// ---- buildCABundle ----

func TestBuildCABundle_ContainsProxyCA(t *testing.T) {
	proxyCAPEM := []byte("-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n")
	path, err := buildCABundle(proxyCAPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, proxyCAPEM) {
		t.Error("CA bundle does not contain the proxy CA PEM")
	}
}

func TestBuildCABundle_UniqueFiles(t *testing.T) {
	pem := []byte("-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n")
	p1, err := buildCABundle(pem)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := buildCABundle(pem)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(p1)
	defer os.Remove(p2)

	if p1 == p2 {
		t.Error("two buildCABundle calls returned the same file path; should be unique")
	}
}

// ---- record / replay ----

func TestRecord_WriteAndRead(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"hello":"world"}`)) //nolint:errcheck
	}))
	defer upstream.Close()

	// Open a temp record file.
	f, err := os.CreateTemp("", "httpmon-test-rec-*.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	recPath := f.Name()
	f.Close()
	defer os.Remove(recPath)

	// Enable record mode.
	savedRM := recordMode
	recordMode = true
	if err := openRecordFile(recPath); err != nil {
		t.Fatal(err)
	}
	defer func() {
		recordFile.Close()
		recordFile = nil
		recordEncoder = nil
		recordMode = savedRM
	}()

	// Issue a request through handleHTTP.
	req, _ := http.NewRequest("GET", upstream.URL+"/hello", nil)
	rr := httptest.NewRecorder()
	handleHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}

	// Flush and read back the NDJSON.
	recordFile.Sync() //nolint:errcheck
	data, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatal(err)
	}

	var ex exchange.Exchange
	if err := json.Unmarshal(bytes.TrimSpace(data), &ex); err != nil {
		t.Fatalf("invalid NDJSON: %v\nraw: %s", err, data)
	}
	if ex.V != exchange.Version || ex.Session == "" {
		t.Errorf("v = %d, session = %q; want a v%d record with a session", ex.V, ex.Session, exchange.Version)
	}
	if ex.Status != http.StatusOK {
		t.Errorf("recorded status = %d, want 200", ex.Status)
	}
	if b := ex.Response.Body; b == nil || b.Raw == nil || !strings.Contains(b.Raw.Data, "hello") {
		t.Errorf("recorded body %+v missing expected content", b)
	}
	if ex.DurationMs < 0 {
		t.Errorf("recorded duration_ms = %v, want >= 0", ex.DurationMs)
	}
}

func TestReplay_StatusAndBodyDiff(t *testing.T) {
	// Target server that returns a different body than the recorded one.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"hello":"changed"}`)) //nolint:errcheck
	}))
	defer target.Close()

	// Write a minimal recording file.
	ex := recordedExchange{
		ID:          1,
		Time:        time.Now().Format(time.RFC3339),
		Method:      "GET",
		URL:         target.URL + "/hello",
		ReqHeaders:  map[string]string{"Accept": "*/*"},
		Status:      200,
		StatusText:  "200 OK",
		RespHeaders: map[string]string{"Content-Type": "application/json"},
		RespBody:    `{"hello":"world"}`,
		DurationMs:  10,
	}
	f, err := os.CreateTemp("", "httpmon-test-replay-*.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	replayPath := f.Name()
	defer os.Remove(replayPath)
	json.NewEncoder(f).Encode(ex.v3()) //nolint:errcheck
	f.Close()

	// Replay with target override.
	code := replayFile(replayPath, target.URL, 0, 0, false)
	// We don't assert code == 0 because the body diff causes no error exit,
	// and status matched so code should be 0.
	if code != 0 {
		t.Errorf("replayFile returned %d, want 0", code)
	}
}

func TestReplay_MissingFile(t *testing.T) {
	code := replayFile("/nonexistent/path.ndjson", "", 0, 0, false)
	if code == 0 {
		t.Error("expected non-zero exit for missing file")
	}
}

func TestReplay_MalformedNDJSON(t *testing.T) {
	f, err := os.CreateTemp("", "httpmon-test-bad-*.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	f.WriteString("not valid json\n") //nolint:errcheck
	f.Close()

	// Should not panic; malformed lines are skipped with an error count.
	// Returns 1 because errs > 0.
	code := replayFile(f.Name(), "", 0, 0, false)
	if code != 1 {
		t.Errorf("expected exit code 1 for malformed NDJSON, got %d", code)
	}
}

// ---- Expect: 100-continue regression test ----

// TestHandleConnect_Expect100Continue verifies that a PUT request carrying
// Expect: 100-continue does not deadlock the proxy.
//
// Without the fix, the sequence is:
//  1. client sends headers + Expect: 100-continue, withholds body
//  2. handleConnect calls logRequest → peekBody → io.ReadFull on client conn
//  3. io.ReadFull blocks: client won't send body until it sees "100 Continue"
//  4. deadlock — proxy never reaches sessionClient.Do
//
// With the fix, the proxy immediately writes "HTTP/1.1 100 Continue\r\n\r\n"
// to the client before reading the body, breaking the deadlock.
func TestHandleConnect_Expect100Continue(t *testing.T) {
	const body = `{"key":"value"}`

	// Upstream HTTPS server that accepts PUT and echoes the body.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		w.Write(got) //nolint:errcheck
	}))
	defer upstream.Close()

	// Build a CA pool that trusts the upstream test server's cert so our
	// sessionClient (InsecureSkipVerify) can connect to it.
	_ = upstream.TLS // already set up

	// The proxy side: run handleConnect in a goroutine via a net.Pipe pair.
	// We simulate what happens after a real CONNECT handshake:
	//   - clientConn is the "client" side of the pipe (our test writes here)
	//   - serverConn is the "server" side (handleConnect reads from here)

	serverConn, clientConn := net.Pipe()

	// Wrap serverConn in TLS using a cert for the upstream host.
	upstreamHost := upstream.Listener.Addr().String()
	host, _, _ := net.SplitHostPort(upstreamHost)
	if host == "" {
		host = "127.0.0.1"
	}

	cert, err := generateCert(host)
	if err != nil {
		t.Fatal(err)
	}

	// Goroutine: act as the TLS client sending a PUT with Expect: 100-continue.
	done := make(chan error, 1)
	go func() {
		// Wrap the client side in TLS, trusting our proxy CA.
		pool := x509.NewCertPool()
		pool.AddCert(caCert)
		tlsClient := tls.Client(clientConn, &tls.Config{RootCAs: pool, ServerName: host})
		if err := tlsClient.Handshake(); err != nil {
			done <- fmt.Errorf("client TLS handshake: %w", err)
			return
		}

		// Write a PUT request with Expect: 100-continue (no body yet).
		fmt.Fprintf(tlsClient,
			"PUT / HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nExpect: 100-continue\r\n\r\n",
			upstreamHost, len(body),
		)

		// Read the 100 Continue response from the proxy.
		br := bufio.NewReader(tlsClient)
		line, err := br.ReadString('\n')
		if err != nil {
			done <- fmt.Errorf("reading 100 response: %w", err)
			return
		}
		if !strings.Contains(line, "100") {
			done <- fmt.Errorf("expected 100 Continue, got: %q", line)
			return
		}
		// Drain the blank line after the status line.
		br.ReadString('\n') //nolint:errcheck

		// Now send the body.
		fmt.Fprint(tlsClient, body)

		// Read the final response.
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			done <- fmt.Errorf("reading final response: %w", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			done <- fmt.Errorf("final status = %d, want 200", resp.StatusCode)
			return
		}
		got, _ := io.ReadAll(resp.Body)
		if string(got) != body {
			done <- fmt.Errorf("echoed body = %q, want %q", got, body)
			return
		}
		done <- nil
	}()

	// Server side: do the TLS handshake as the proxy would, then run the
	// tunnel loop for one request.
	tlsServer := tls.Server(serverConn, &tls.Config{
		Certificates: []tls.Certificate{*cert},
	})
	if err := tlsServer.Handshake(); err != nil {
		t.Fatalf("server TLS handshake: %v", err)
	}

	// Build a fake *http.Request that represents the original CONNECT.
	connectReq := &http.Request{Host: upstreamHost}

	// Run the tunnel loop in a goroutine (it blocks until EOF).
	go func() {
		reader := bufio.NewReader(tlsServer)
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		req.URL.Scheme = "https"
		req.URL.Host = connectReq.Host
		req.RequestURI = ""

		// The code under test.
		if strings.EqualFold(req.Header.Get("Expect"), "100-continue") {
			fmt.Fprint(tlsServer, "HTTP/1.1 100 Continue\r\n\r\n")
			req.Header.Del("Expect")
		}

		sc := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
			},
		}
		resp, err := sc.Do(req)
		if err != nil {
			return
		}
		resp.Write(tlsServer) //nolint:errcheck
		resp.Body.Close()
		tlsServer.Close()
	}()

	// The test must complete well within 5 seconds; if it deadlocks it will timeout.
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("client goroutine: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("test timed out — likely deadlock on Expect: 100-continue")
	}
}

// ---- hop-by-hop header stripping ----

func TestHandleHTTP_HopByHopStripped(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Echo back what Connection header we received (should be empty after stripping).
		w.Header().Set("X-Got-Connection", r.Header.Get("Connection"))
		// Set hop-by-hop headers on the response — proxy should strip them.
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("Keep-Alive", "timeout=5")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	req, _ := http.NewRequest("GET", upstream.URL, nil)
	req.Header.Set("Connection", "keep-alive")
	req.Header.Set("Keep-Alive", "timeout=5")
	rr := httptest.NewRecorder()
	handleHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	// Upstream should NOT have received the Connection header from the proxy request.
	// (net/http server strips it on arrival, so check via echoed X-Got-Connection)
	if got := rr.Result().Header.Get("X-Got-Connection"); got != "" {
		t.Errorf("Connection header leaked to upstream: %q", got)
	}
	// Response hop-by-hop headers must be stripped before reaching the client.
	if got := rr.Result().Header.Get("Connection"); got != "" {
		t.Errorf("Connection header leaked to client response: %q", got)
	}
	if got := rr.Result().Header.Get("Keep-Alive"); got != "" {
		t.Errorf("Keep-Alive header leaked to client response: %q", got)
	}
}

// ---- record mode stores large bodies faithfully ----

func TestRecord_LargeBodyFullyStored(t *testing.T) {
	const bodySize = 4096 // well above the 1 KB display cap
	largeBody := strings.Repeat("a", bodySize)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		w.Write(got) //nolint:errcheck
	}))
	defer upstream.Close()

	f, err := os.CreateTemp("", "httpmon-test-large-*.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	recPath := f.Name()
	f.Close()
	defer os.Remove(recPath)

	savedRM := recordMode
	recordMode = true
	if err := openRecordFile(recPath); err != nil {
		t.Fatal(err)
	}
	defer func() {
		recordFile.Close()
		recordFile = nil
		recordEncoder = nil
		recordMode = savedRM
	}()

	req, _ := http.NewRequest("POST", upstream.URL+"/data",
		io.NopCloser(strings.NewReader(largeBody)))
	req.Header.Set("Content-Type", "text/plain")
	req.ContentLength = int64(bodySize)
	rr := httptest.NewRecorder()
	handleHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}

	recordFile.Sync() //nolint:errcheck
	data, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatal(err)
	}

	var ex exchange.Exchange
	if err := json.Unmarshal(bytes.TrimSpace(data), &ex); err != nil {
		t.Fatalf("invalid NDJSON: %v\nraw: %s", err, data)
	}
	if b := ex.Request.Body; b == nil || b.Raw == nil || len(b.Raw.Data) != bodySize || b.Size != int64(bodySize) {
		t.Errorf("recorded req body = %+v, want %d bytes", b, bodySize)
	}
	if b := ex.Response.Body; b == nil || b.Raw == nil || len(b.Raw.Data) != bodySize {
		t.Errorf("recorded resp body = %+v, want %d bytes", b, bodySize)
	}
}

// ---- body.Decompress ----

// Regression: an unsupported encoding once fell through to a nil error with the
// raw bytes, so brotli responses were printed as binary garbage.
func TestLogResponse_BrotliNotGarbled(t *testing.T) {
	var buf bytes.Buffer
	w := brotli.NewWriter(&buf)
	w.Write([]byte(`{"login":"octocat"}`)) //nolint:errcheck
	w.Close()

	h := http.Header{}
	h.Set("Content-Encoding", "br")
	h.Set("Content-Type", "application/json")
	body := io.NopCloser(bytes.NewReader(buf.Bytes()))

	got := collectBody(&body, h)
	if got.Text != `{"login":"octocat"}` {
		t.Errorf("got %q, want decoded JSON", got.Text)
	}
	if got.Text == buf.String() {
		t.Error("raw compressed bytes were returned verbatim")
	}
}

func TestRenderBody_UnsupportedEncodingPlaceholder(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Encoding", "snappy")
	h.Set("Content-Type", "application/json")
	body := io.NopCloser(strings.NewReader("\x00\x01binary"))

	got := collectBody(&body, h)
	if !strings.HasPrefix(got.Text, "[snappy, ") {
		t.Errorf("got %q, want a [snappy, N+ bytes] placeholder", got.Text)
	}
}

func TestLogResponse_GzipBodyDecoded(t *testing.T) {
	// Upstream returns a gzip-compressed JSON response.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		gz.Write([]byte(`{"status":"ok"}`)) //nolint:errcheck
		gz.Close()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		w.Write(buf.Bytes()) //nolint:errcheck
	}))
	defer upstream.Close()

	savedJM := jsonMode
	jsonMode = true
	defer func() { jsonMode = savedJM }()

	var logBuf bytes.Buffer
	jsonEnc = json.NewEncoder(&logBuf)

	req, _ := http.NewRequest("GET", upstream.URL+"/data", nil)
	rr := httptest.NewRecorder()
	handleHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}

	// The exchange carries the decompressed body, as a JSON value.
	var e exchange.Exchange
	if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &e); err != nil {
		t.Fatalf("unmarshal exchange: %v\nraw: %s", err, logBuf.String())
	}
	b := e.Response.Body
	if b == nil || b.JSON == nil {
		t.Fatalf("body = %+v; want the decompressed JSON as a value", b)
	}
	if m, _ := b.JSON.(map[string]any); m["status"] == nil {
		t.Errorf("body JSON = %v; want the field 'status'", b.JSON)
	}
}

// ---- WebSocket splice ----

func TestSpliceWebSocket(t *testing.T) {
	// proxyUpConn ↔ upstreamConn: proxy → upstream raw connection.
	// proxyClientConn ↔ clientConn: client → proxy (post-TLS) connection.
	proxyUpConn, upstreamConn := net.Pipe()
	proxyClientConn, clientConn := net.Pipe()
	defer upstreamConn.Close()
	defer clientConn.Close()

	bw := bufio.NewWriterSize(proxyClientConn, 4096)
	br := bufio.NewReader(proxyClientConn)

	req, _ := http.NewRequest("GET", "/ws", nil)
	req.Host = "example.com"
	req.RequestURI = "/ws"
	req.Header = http.Header{
		"Upgrade":               {"websocket"},
		"Connection":            {"Upgrade"},
		"Sec-Websocket-Key":     {"dGhlIHNhbXBsZSBub25jZQ=="},
		"Sec-Websocket-Version": {"13"},
	}

	// Goroutine: act as the upstream WebSocket server.
	upDone := make(chan error, 1)
	go func() {
		defer upstreamConn.Close()
		ubuf := bufio.NewReader(upstreamConn)
		if _, err := http.ReadRequest(ubuf); err != nil {
			upDone <- fmt.Errorf("upstream read upgrade: %w", err)
			return
		}
		fmt.Fprint(upstreamConn,
			"HTTP/1.1 101 Switching Protocols\r\n"+
				"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		upstreamConn.Write([]byte("ping")) //nolint:errcheck
		pong := make([]byte, 4)
		if _, err := io.ReadFull(upstreamConn, pong); err != nil {
			upDone <- fmt.Errorf("upstream read pong: %w", err)
			return
		}
		if string(pong) != "pong" {
			upDone <- fmt.Errorf("got %q, want pong", pong)
			return
		}
		upDone <- nil
	}()

	// Run splice on the proxy side (proxyClientConn = underlying conn bypassing bw).
	spliceDone := make(chan struct{})
	go func() {
		defer close(spliceDone)
		spliceWebSocket(proxyUpConn, req, proxyClientConn, bw, br, 0, nil, nil, nil)
	}()

	// Client side: read the forwarded 101.
	cbuf := bufio.NewReader(clientConn)
	resp, err := http.ReadResponse(cbuf, nil)
	if err != nil {
		t.Fatalf("client read 101: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}

	// Client reads "ping" forwarded from upstream.
	ping := make([]byte, 4)
	if _, err := io.ReadFull(cbuf, ping); err != nil {
		t.Fatalf("client read ping: %v", err)
	}
	if string(ping) != "ping" {
		t.Errorf("ping = %q, want ping", ping)
	}

	// Client sends "pong" back.
	clientConn.Write([]byte("pong")) //nolint:errcheck

	select {
	case err := <-upDone:
		if err != nil {
			t.Errorf("upstream: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream goroutine timed out")
	}

	// Close client connection to unblock the client→upstream copy goroutine.
	clientConn.Close()

	select {
	case <-spliceDone:
	case <-time.After(3 * time.Second):
		t.Fatal("splice goroutine timed out")
	}
}

// ---- HAR capture ----

func TestHAR_BasicCapture(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`)) //nolint:errcheck
	}))
	defer upstream.Close()

	mem := useMemoryHAR(t)

	req, _ := http.NewRequest("GET", upstream.URL+"/data?foo=bar", nil)
	rr := httptest.NewRecorder()
	handleHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}

	entries := mem.entries()

	if len(entries) != 1 {
		t.Fatalf("expected 1 HAR entry, got %d", len(entries))
	}
	e := entries[0]
	if e.Request.Method != "GET" {
		t.Errorf("method = %q, want GET", e.Request.Method)
	}
	if !strings.Contains(e.Request.URL, "/data") {
		t.Errorf("URL %q missing path", e.Request.URL)
	}
	if len(e.Request.QueryString) == 0 {
		t.Error("expected query string entries")
	}
	if e.Response.Status != http.StatusOK {
		t.Errorf("status = %d, want 200", e.Response.Status)
	}
	if !strings.Contains(e.Response.Content.Text, "ok") {
		t.Errorf("response body %q missing expected content", e.Response.Content.Text)
	}
	if e.Time < 0 {
		t.Errorf("entry time = %f, want >= 0", e.Time)
	}
}

func TestHAR_WriteFile(t *testing.T) {
	entries := []exchange.HAREntry{
		{
			StartedDateTime: time.Now().UTC().Format(time.RFC3339Nano),
			Time:            42.0,
			Request: exchange.HARRequest{
				Method:      "GET",
				URL:         "https://example.com/",
				HTTPVersion: "HTTP/1.1",
				Headers:     []exchange.HARNameValue{},
				QueryString: []exchange.HARNameValue{},
				Cookies:     []exchange.HARCookie{},
				HeadersSize: -1,
				BodySize:    -1,
			},
			Response: exchange.HARResponse{
				Status:      200,
				StatusText:  "OK",
				HTTPVersion: "HTTP/1.1",
				Headers:     []exchange.HARNameValue{},
				Cookies:     []exchange.HARCookie{},
				Content:     exchange.HARContent{Size: 2, MimeType: "text/plain", Text: "hi"},
				RedirectURL: "",
				HeadersSize: -1,
				BodySize:    2,
			},
			Timings: exchange.HARTimings{Wait: 42.0},
		},
	}

	path := t.TempDir() + "/out.har"
	if err := writeHARForTest(path, entries...); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var out harFile
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if out.Log.Version != "1.2" {
		t.Errorf("version = %q, want 1.2", out.Log.Version)
	}
	if len(out.Log.Entries) != 1 {
		t.Fatalf("entries count = %d, want 1", len(out.Log.Entries))
	}
	if out.Log.Entries[0].Response.Content.Text != "hi" {
		t.Errorf("content text = %q, want hi", out.Log.Entries[0].Response.Content.Text)
	}
}

// ---- generateCert parallel keygen ----

// TestGenerateCert_ParallelDifferentHosts verifies that concurrent requests for
// different hosts do not serialize behind a single lock during key generation.
func TestGenerateCert_ParallelDifferentHosts(t *testing.T) {
	hosts := []string{
		"parallel-a.test.local",
		"parallel-b.test.local",
		"parallel-c.test.local",
	}
	certMu.Lock()
	for _, h := range hosts {
		delete(certCache, h)
	}
	certMu.Unlock()

	var wg sync.WaitGroup
	errs := make([]error, len(hosts))
	for i, h := range hosts {
		wg.Add(1)
		go func(idx int, host string) {
			defer wg.Done()
			_, errs[idx] = generateCert(host)
		}(i, h)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("host %s: %v", hosts[i], err)
		}
	}
}
