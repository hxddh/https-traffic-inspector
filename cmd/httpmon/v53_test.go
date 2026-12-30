package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hxddh/https-traffic-inspector/v5/internal/exchange"
	"github.com/hxddh/https-traffic-inspector/v5/internal/rules"
	"github.com/hxddh/https-traffic-inspector/v5/internal/store"
)

// waitExchanges waits for n records and returns them.
func waitExchanges(t *testing.T, m *memRecorder, n int) []*exchange.Exchange {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if l := m.exchanges(); len(l) >= n {
			return l
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d exchanges recorded, want %d", len(m.exchanges()), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// plainProxied is an HTTP/1.1 client going through httpmon.
func plainProxied(t *testing.T) *http.Client {
	t.Helper()
	c := h2ProxiedClient(t)
	tr := c.Transport.(*http.Transport)
	tr.ForceAttemptHTTP2 = false
	tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	return c
}

func readAll(resp *http.Response, err error) (string, error) {
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// jsonStr quotes s for JSON; a Windows path has backslashes.
func jsonStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// ---- A1: truncation ----

// A body the upstream cut off reached the client as a complete response.
func TestTruncatedResponseFailsForTheClient(t *testing.T) {
	cut := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/length" {
			w.Header().Set("Content-Length", "1000")
		}
		io.WriteString(w, strings.Repeat("x", 100)) //nolint:errcheck
		w.(http.Flusher).Flush()
		time.Sleep(20 * time.Millisecond)
		panic(http.ErrAbortHandler)
	})
	useInsecureUpstream(t)
	captureText(t)
	h1, h2 := httptest.NewTLSServer(cut), newH2TLSServer(cut)
	defer h1.Close()
	defer h2.Close()
	for name, tc := range map[string]struct {
		client *http.Client
		url    string
	}{
		"h1 chunked":        {plainProxied(t), h1.URL + "/chunked"},
		"h1 length":         {plainProxied(t), h1.URL + "/length"},
		"h2":                {h2ProxiedClient(t), h2.URL + "/x"},
		"h1 client over h2": {plainProxied(t), h2.URL + "/x"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := useMemoryHAR(t)
			body, err := readAll(tc.client.Get(tc.url))
			if err == nil {
				t.Errorf("the client took %d bytes for the whole body", len(body))
			}
			e := waitExchanges(t, rec, 1)[0]
			if c := e.Response.Cut; c == nil || c.By != "upstream" {
				t.Errorf("cut = %+v, want by upstream", c)
			}
		})
	}
}

// ---- transparency ----

type seen struct {
	header http.Header
	host   string
	body   string
	te     []string
	length int64
}

// What the upstream and the client see must not depend on httpmon being there.
func TestTransparent(t *testing.T) {
	got := make(chan seen, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- seen{r.Header.Clone(), r.Host, string(b), r.TransferEncoding, r.ContentLength}
		h := w.Header()
		switch r.URL.Path {
		case "/bare":
			h["Content-Type"], h["Date"] = nil, nil
			io.WriteString(w, "<html>not sniffed</html>") //nolint:errcheck
		case "/multi":
			h.Add("Set-Cookie", "a=1")
			h.Add("Set-Cookie", "b=2")
			h.Set("X-Empty", "")
			w.WriteHeader(299)
		case "/304":
			h.Set("Etag", `"v1"`)
			w.WriteHeader(304)
		case "/redirect":
			http.Redirect(w, r, "/bare", http.StatusFound)
		case "/head":
			h.Set("Content-Length", "12345")
		case "/gzip":
			h.Set("Content-Encoding", "gzip")
			w.Write([]byte{0x1f, 0x8b, 0, 1, 2}) //nolint:errcheck
		}
	}))
	defer up.Close()
	captureText(t)

	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	direct := &http.Client{CheckRedirect: noRedirect, Transport: &http.Transport{DisableCompression: true}}
	proxied := plainProxied(t)
	proxied.CheckRedirect = noRedirect
	proxied.Transport.(*http.Transport).DisableCompression = true

	for _, tc := range []struct {
		method, path, body string
		header             http.Header
	}{
		{"GET", "/bare", "", http.Header{"User-Agent": {""}}}, // sends none
		{"GET", "/bare", "", http.Header{"User-Agent": {"curl/8"}, "Accept-Encoding": {"br"}}},
		{"POST", "/multi", "payload", http.Header{"X-Dup": {"1", "2"}, "Te": {"trailers"}}},
		{"GET", "/304", "", http.Header{"If-None-Match": {`"v1"`}}},
		{"GET", "/redirect", "", nil},
		{"HEAD", "/head", "", nil},
		{"GET", "/gzip", "", nil},
		{"DELETE", "/multi", "", nil},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			do := func(c *http.Client) (seen, *http.Response, string) {
				var r io.Reader
				if tc.body != "" {
					r = strings.NewReader(tc.body)
				}
				req, _ := http.NewRequest(tc.method, up.URL+tc.path, r)
				for k, v := range tc.header {
					req.Header[k] = v
				}
				resp, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				b, err := readAll(resp, nil)
				if err != nil {
					t.Fatal(err)
				}
				resp.Header.Del("Date")
				return <-got, resp, b
			}
			dUp, dResp, dBody := do(direct)
			pUp, pResp, pBody := do(proxied)
			dUp.header.Del("Te") // hop-by-hop; httpmon speaks for itself
			pUp.header.Del("Te")
			if !reflect.DeepEqual(dUp, pUp) {
				t.Errorf("the upstream saw\n  direct:  %+v\n  proxied: %+v", dUp, pUp)
			}
			if dResp.StatusCode != pResp.StatusCode || dBody != pBody || !reflect.DeepEqual(dResp.Header, pResp.Header) ||
				dResp.ContentLength != pResp.ContentLength {
				t.Errorf("the client saw\n  direct:  %d %v %d %q\n  proxied: %d %v %d %q", dResp.StatusCode, dResp.Header, dResp.ContentLength, dBody,
					pResp.StatusCode, pResp.Header, pResp.ContentLength, pBody)
			}
		})
	}
}

func TestInterimResponsesReachTheClientAndTheRecord(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</a.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		io.WriteString(w, "ok") //nolint:errcheck
	}))
	defer up.Close()
	captureText(t)
	rec := useMemoryHAR(t)
	var hints atomic.Int32
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
			if code == 103 && h.Get("Link") != "" {
				hints.Add(1)
			}
			return nil
		}})
	req, _ := http.NewRequestWithContext(ctx, "GET", up.URL+"/", nil)
	if _, err := readAll(plainProxied(t).Do(req)); err != nil {
		t.Fatal(err)
	}
	if hints.Load() != 1 {
		t.Errorf("the client saw %d early hints, want 1", hints.Load())
	}
	e := waitExchanges(t, rec, 1)[0]
	if len(e.Informational) != 1 || e.Informational[0].Status != 103 || e.Informational[0].Headers.HTTP().Get("Link") == "" {
		t.Errorf("informational = %+v", e.Informational)
	}
	if e.Client == nil || e.Client.ConnID == 0 || e.Client.Addr == "" {
		t.Errorf("client = %+v", e.Client)
	}
}

// ---- A2: secrets ----

// A secret must not reach any output, whatever part of a request it was in.
func TestSecretsReachNoOutput(t *testing.T) {
	const secret = "S3CR3Tmarker"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "sid="+secret+"; Path=/")
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "/next?access_token="+secret)
			w.WriteHeader(302)
			return
		}
		io.WriteString(w, `{"ok":true}`) //nolint:errcheck
	}))
	defer up.Close()
	useRules(t, nil, nil, nil)
	rs, err := rules.NewSet(nil, nil, nil, "*/hdr* => request set Authorization: Bearer "+secret)
	if err != nil {
		t.Fatal(err)
	}
	activeRules = rs

	js := captureJSON(t)
	dir := filepath.Join(t.TempDir(), "s")
	savedRedact := redactCaptures
	redactCaptures = true
	defer func() { redactCaptures = savedRedact }()
	useSession(t, dir, false)
	client := proxyClient(t)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	dead.Close()
	for _, u := range []string{up.URL + "/hdr?api_key=" + secret, up.URL + "/redirect", "http://" + dead.Addr().String() + "/x?token=" + secret} {
		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		req.Header.Set("Cookie", "sid="+secret)
		req.Header.Set("X-Api-Key", secret)
		body, _ := readAll(client.Do(req))
		if strings.Contains(body, secret) {
			t.Errorf("error page shows the secret: %s", body)
		}
	}
	drainInflight(2 * time.Second)
	closeRecordWriter()
	outputs := map[string]string{"json": js.String()}
	filepath.Walk(dir, func(p string, i os.FileInfo, err error) error { //nolint:errcheck
		if err == nil && !i.IsDir() {
			b, _ := os.ReadFile(p)
			outputs["session "+filepath.Base(p)] = string(b)
		}
		return nil
	})
	for _, f := range []string{"summary", "text", "json", "har", "curl"} {
		outputs["query "+f], _ = runQuery(t, dir, "--format", f)
	}
	outputs["diagnose"], _ = runQuery(t, dir, "--diagnose")
	for name, out := range outputs {
		if strings.Contains(out, secret) {
			i := strings.Index(out, secret)
			t.Errorf("%s shows the secret: …%s…", name, out[max(0, i-120):i+len(secret)])
		}
	}
	if !strings.Contains(outputs["query summary"], "/hdr") {
		t.Errorf("nothing recorded: %q", outputs["query summary"])
	}
}

// ---- A3: requests to the proxy itself ----

func TestSelfTargetIsAnsweredOnce(t *testing.T) {
	captureText(t)
	rec := useMemoryHAR(t)
	addr := startTestProxy(t)
	host, port, _ := net.SplitHostPort(addr)
	savedIP, savedPort := proxyListenIP, proxyPort
	proxyListenIP, proxyPort = net.ParseIP(host), port
	defer func() { proxyListenIP, proxyPort = savedIP, savedPort }()

	c := &http.Client{Timeout: 5 * time.Second}
	body, err := readAll(c.Get("http://" + addr + "/"))
	if err != nil || !strings.Contains(body, "httpmon proxy") {
		t.Errorf("page: %q %v", body, err)
	}
	body, err = readAll(c.Get("http://localhost:" + port + selfCAPath))
	block, _ := pem.Decode([]byte(body))
	if err != nil || block == nil || block.Type != "CERTIFICATE" {
		t.Errorf("CA: %q %v", body, err)
	}
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != http.StatusLoopDetected {
		t.Errorf("CONNECT to itself: %v %v", resp, err)
	}
	if n := len(rec.exchanges()); n != 0 {
		t.Errorf("%d exchanges recorded", n)
	}
}

// ---- B ----

func TestReplayTimesOut(t *testing.T) {
	stop := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "data: 1\n\n") //nolint:errcheck
		w.(http.Flusher).Flush()
		<-stop
	}))
	defer up.Close()
	defer close(stop)
	captureText(t)
	e := &exchange.Exchange{V: 4, ID: 1, Kind: "http", Method: "GET", URL: up.URL + "/", Status: 200, Response: &exchange.Message{}}
	start := time.Now()
	res := replayWithTimeout(200*time.Millisecond, newUpstreamClient(false), e, "")
	if res.Err == "" || time.Since(start) > 5*time.Second {
		t.Errorf("err %q after %s", res.Err, time.Since(start))
	}
}

// --wait --after N hung for ever once the session started again, because the
// new session's ids start at 1.
func TestWaitAfterRestart(t *testing.T) {
	dir := t.TempDir()
	cur := filepath.Join(dir, store.Current)
	line := func(id int, path string) string {
		b, _ := json.Marshal(&exchange.Exchange{V: exchange.Version, ID: id, Method: "GET", URL: "http://h/" + path})
		return string(b) + "\n"
	}
	old := ""
	for id := range 5 {
		old += line(id+1, "old")
	}
	os.WriteFile(cur, []byte(old), 0o600) //nolint:errcheck
	st, err := store.Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	q := &queryFilter{after: 5}
	found := make(chan bool, 1)
	go func() {
		ok := false
		_, _ = waitFor(st, q, 5*time.Second, nil, func(e *exchange.Exchange) bool {
			ok = q.match(e)
			return !ok
		})
		found <- ok
	}()
	time.Sleep(300 * time.Millisecond)
	os.Remove(cur)                                   // fails on Windows, where the file is then cut short instead
	os.WriteFile(cur, []byte(line(1, "new")), 0o600) //nolint:errcheck
	if !<-found {
		t.Error("the new session's #1 was not matched")
	}
}

// ---- C ----

// A client that resolved the name itself connects to an IP address, and asks
// for the name in its TLS handshake.
func TestSNINamesTheCertificateAndTheUpstream(t *testing.T) {
	name := make(chan string, 4)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })) //nolint:errcheck
	up.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		name <- h.ServerName
		return nil, nil
	}}
	up.StartTLS()
	defer up.Close()
	useInsecureUpstream(t)
	savedInsecure := insecureUpstream
	insecureUpstream = true
	defer func() { insecureUpstream = savedInsecure }()
	captureText(t)
	rec := useMemoryHAR(t)

	conn, _ := connectThrough(t, up.Listener.Addr().String())
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	tc := tls.Client(conn, &tls.Config{ServerName: "api.example.test", RootCAs: pool})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("certificate does not cover the name asked for: %v", err)
	}
	fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n")
	if body, err := readAll(http.ReadResponse(bufio.NewReader(tc), nil)); err != nil || body != "ok" {
		t.Fatalf("%q %v", body, err)
	}
	if got := <-name; got != "api.example.test" {
		t.Errorf("upstream was asked for %q", got)
	}
	if e := waitExchanges(t, rec, 1)[0]; e.Client == nil || e.Client.TLSName != "api.example.test" {
		t.Errorf("client = %+v", e.Client)
	}
}

func TestTunnelClosedWithoutARequestIsRecorded(t *testing.T) {
	captureText(t)
	rec := useMemoryHAR(t)
	conn, _ := connectThrough(t, "pinned.example.test:443")
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	tc.Close()
	e := waitExchanges(t, rec, 1)[0]
	if e.Tunnel == nil || !e.Tunnel.Unused || e.Error != nil {
		t.Errorf("%+v %+v", e.Tunnel, e.Error)
	}
}

func TestOpenTunnelIsRecordedAtTheEnd(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			io.WriteString(c, "220 hello\r\n") //nolint:errcheck
			io.Copy(io.Discard, c)             //nolint:errcheck
			c.Close()
		}
	}()
	captureText(t)
	rec := useMemoryHAR(t)
	_, br := connectThrough(t, ln.Addr().String())
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	finishTunnels()
	e := waitExchanges(t, rec, 1)[0]
	if e.Tunnel == nil || !e.Tunnel.Open || e.Tunnel.BytesDown != 11 {
		t.Errorf("tunnel = %+v", e.Tunnel)
	}
}

func TestClientTLSErrorsAreToldApart(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{errors.New("remote error: tls: unknown certificate authority"), exchange.KindClientTLS},
		{errors.New("remote error: tls: bad certificate"), exchange.KindClientTLS},
		{errors.New("tls: client offered only unsupported versions: [301]"), exchange.KindClientTLSOther},
		{io.EOF, exchange.KindClientTLSOther},
	} {
		if kind, _ := describeClientTLSError("h", tc.err); kind != tc.want {
			t.Errorf("%v: %s, want %s", tc.err, kind, tc.want)
		}
	}
}

func TestOverlappingDialsAreOneConnectPhase(t *testing.T) {
	ctx, ut := withUpstreamTrace(context.Background())
	tr := httptrace.ContextClientTrace(ctx)
	start := time.Now()
	tr.ConnectStart("tcp", "[2001:db8::1]:443")
	time.Sleep(30 * time.Millisecond)
	tr.ConnectStart("tcp", "192.0.2.1:443")
	time.Sleep(20 * time.Millisecond)
	tr.ConnectDone("tcp", "192.0.2.1:443", nil)
	took := time.Since(start)
	tr.ConnectDone("tcp", "[2001:db8::1]:443", errors.New("dial tcp: operation was canceled"))
	if ut.tcpDur < 50*time.Millisecond || ut.tcpDur > took {
		t.Errorf("tcp = %s, want about %s", ut.tcpDur, took)
	}
	var ci exchange.ConnInfo
	ut.fillConn(&ci, nil, time.Now())
	if len(ci.Attempts) != 2 || ci.Attempts[0].Error != "abandoned" || ci.Attempts[1].Error != "" || ci.Attempts[1].StartMs < 25 {
		t.Errorf("attempts = %+v", ci.Attempts)
	}
}

func TestCommandExitCodeFollowsTheShell(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	if got, _ := commandExitCode(exec.Command("sh", "-c", "exit 7").Run()); got != 7 {
		t.Errorf("exit 7: %d", got)
	}
	if runtime.GOOS != "windows" { // which has no signals to be killed by
		if got, _ := commandExitCode(exec.Command("sh", "-c", "kill -TERM $$").Run()); got != 143 {
			t.Errorf("SIGTERM: %d, want 143", got)
		}
	}
	if got, _ := commandExitCode(exec.Command("httpmon-no-such-command").Run()); got != 127 {
		t.Errorf("not found: %d, want 127", got)
	}
}

// ---- D ----

func TestStallIsReported(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/sse") {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: {\"a\":1}\n\ndata: {\"a\":2}\n\n") //nolint:errcheck
		} else {
			io.WriteString(w, strings.Repeat("x", 4096)) //nolint:errcheck
		}
		w.(http.Flusher).Flush()
		time.Sleep(1100 * time.Millisecond)
		io.WriteString(w, "data: end\n\n") //nolint:errcheck
	}))
	defer up.Close()
	out := captureText(t)
	summaryMode = true
	defer func() { summaryMode = false }()
	rec := useMemoryHAR(t)
	c := plainProxied(t)
	for _, p := range []string{"/file", "/sse"} {
		if _, err := readAll(c.Get(up.URL + p)); err != nil {
			t.Fatal(err)
		}
	}
	l := waitExchanges(t, rec, 2)
	f := l[0].Response.Body.Flow
	if f == nil || f.GapBy != "upstream" || f.GapAt != 4096 || f.MaxGapMs < 1000 {
		t.Errorf("flow = %+v", f)
	}
	if f := l[1].Response.Body.Flow; f == nil || f.GapEvent != 2 {
		t.Errorf("sse flow = %+v", f)
	}
	if s := l[0].SummaryLine(); !strings.Contains(s, "[stalled 1.1s at 4096 B]") {
		t.Errorf("summary %q", s)
	}
	if s := l[1].SummaryLine(); strings.Contains(s, "stalled") {
		t.Errorf("an event stream is called stalled: %q", s)
	}
	_ = out
	// Displaying a record must not lose what cannot be computed again.
	prepareForDisplayWith(l[0], 1000, false)
	if l[0].Response.Body.Flow == nil {
		t.Error("flow lost on display")
	}
}

func TestJSONRPCMethodIsShown(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`) //nolint:errcheck
	}))
	defer up.Close()
	out := useSummary(t)
	req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"x"}}}`
	if _, err := readAll(plainProxied(t).Post(up.URL+"/mcp", "application/json", strings.NewReader(req))); err != nil {
		t.Fatal(err)
	}
	drainInflight(2 * time.Second)
	if s := out.String(); !strings.Contains(s, "/mcp (tools/call search) → 200") {
		t.Errorf("summary: %q", s)
	}
}

func TestQueryByTraceAndCut(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "req-42")
		if r.URL.Path == "/cut" {
			w.Header().Set("Content-Length", "50")
			w.Header().Set("X-Request-Id", "req-43")
			io.WriteString(w, "short") //nolint:errcheck
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
	}))
	defer up.Close()
	captureText(t)
	useStats(t, "cut")
	dir := filepath.Join(t.TempDir(), "s")
	useSession(t, dir, false)
	c := plainProxied(t)
	req, _ := http.NewRequest("GET", up.URL+"/ok", nil)
	req.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	readAll(c.Do(req))              //nolint:errcheck
	readAll(c.Get(up.URL + "/cut")) //nolint:errcheck
	drainInflight(2 * time.Second)
	closeRecordWriter()
	for arg, want := range map[string]string{"4bf92f3577b34da6a3ce929d0e0e4736": "/ok", "REQ-42": "/ok", "req-43": "/cut"} {
		out, _ := runQuery(t, dir, "--trace", arg)
		if !strings.Contains(out, want) || strings.Count(out, " GET ") != 1 {
			t.Errorf("--trace %s: %q", arg, out)
		}
	}
	out, _ := runQuery(t, dir, "--status", "cut")
	if !strings.Contains(out, "/cut") || strings.Contains(out, "/ok") {
		t.Errorf("--status cut: %q", out)
	}
	tools := mcpTools(false)
	r := mcpCall(t, tools, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_exchanges","arguments":{"session":`+jsonStr(dir)+`,"trace":"req-42"}}}`)
	if txt, _ := toolText(t, r[0]); !strings.Contains(txt, "/ok") || strings.Contains(txt, "/cut") {
		t.Errorf("MCP trace: %q", txt)
	}
}

// Records made before the new fields existed get them when they are read.
func TestOldRecordsGainDerivedFields(t *testing.T) {
	raw := `{"v":4,"id":1,"time":"2026-01-01T00:00:00Z","kind":"http","method":"POST","url":"https://a.test/rpc","status":200,"duration_ms":5,
	 "request":{"headers":{"Content-Type":["application/json"],"X-Request-Id":["abc"]},"body":{"size":46,"content_type":"application/json","json":{},"raw":{"encoding":"utf8","data":"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"}}},
	 "response":{"headers":{"Content-Type":["application/json"],"Set-Cookie":["s=1; SameSite=None"]},"body":{"size":2,"content_type":"application/json","json":{}}},
	 "meta":{"cache":"HIT"}}`
	var e exchange.Exchange
	if err := json.Unmarshal([]byte(raw), &e); err != nil {
		t.Fatal(err)
	}
	prepareForDisplayWith(&e, 1000, false)
	m := e.Meta
	if m == nil || m.Cache != "HIT" || m.RPCMethod != "tools/list" || m.Trace == nil || m.Trace.RequestID != "abc" ||
		len(m.Cookies) != 1 || !strings.Contains(m.Cookies[0].Problem, "requires Secure") {
		b, _ := json.Marshal(m)
		t.Errorf("meta = %s", b)
	}
	var again bytes.Buffer
	json.NewEncoder(&again).Encode(e) //nolint:errcheck
	if strings.Contains(renderExchangeText(&e), "s=1") {
		t.Error("the cookie's value is shown")
	}
}

// ---- E ----

// wsEcho accepts any WebSocket handshake and reports what it was sent.
func wsEcho(t *testing.T, hdr chan<- http.Header) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr <- r.Header.Clone()
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n") //nolint:errcheck
		io.Copy(io.Discard, rw)                                                                                    //nolint:errcheck
	}))
	t.Cleanup(s.Close)
	return s
}

func TestWebSocketFollowsMapAndHeaderRules(t *testing.T) {
	hdr := make(chan http.Header, 1)
	target := wsEcho(t, hdr)
	host := strings.TrimPrefix(target.URL, "http://")
	useRules(t, nil, nil, nil)
	rs, err := rules.NewSet(nil, nil, []string{"ws.example.test => " + host}, "ws.example.test/* => request set X-Debug: 1")
	if err != nil {
		t.Fatal(err)
	}
	activeRules = rs
	captureText(t)
	rec := useMemoryHAR(t)
	conn, err := net.Dial("tcp", startTestProxy(t))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "GET http://ws.example.test/chat HTTP/1.1\r\nHost: ws.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("%v %v", resp, err)
	}
	h := <-hdr
	if h.Get("X-Debug") != "1" {
		t.Errorf("header rule not applied: %v", h)
	}
	if ua, ok := h["User-Agent"]; ok {
		t.Errorf("a User-Agent %q was added", ua)
	}
	conn.Close()
	e := waitExchanges(t, rec, 1)[0]
	if !strings.Contains(e.Rule, "map") || e.Kind != "websocket" || e.Conn == nil || e.Conn.RemoteAddr != host || e.Timings == nil {
		t.Errorf("rule %q kind %q conn %+v timings %+v", e.Rule, e.Kind, e.Conn, e.Timings)
	}
}

func TestClientCertificateIsPresented(t *testing.T) {
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.TLS.PeerCertificates[0].DNSNames[0]) //nolint:errcheck
	}))
	up.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	up.StartTLS()
	defer up.Close()
	captureText(t)

	cert, err := generateCert("client.example.test")
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "both.pem")
	data := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})...)
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := loadClientCert(file, ""); err != nil {
		t.Fatal(err)
	}
	defer func() { upstreamCert = nil }()
	useInsecureUpstream(t)
	if body, err := readAll(plainProxied(t).Get(up.URL)); err != nil || body != "client.example.test" {
		t.Errorf("%q %v", body, err)
	}
	if loadClientCert("", "key.pem") == nil {
		t.Error("--client-key alone was accepted")
	}
}

// An HTTP/1.1 upstream may answer before it has read the whole upload.
func TestEarlyResponseDoesNotCutTheUpload(t *testing.T) {
	const size = 4 << 20
	read := make(chan int64, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).EnableFullDuplex() //nolint:errcheck
		io.WriteString(w, "early")                       //nolint:errcheck
		w.(http.Flusher).Flush()
		n, _ := io.Copy(io.Discard, r.Body)
		read <- n
	}))
	defer up.Close()
	captureText(t)
	rec := useMemoryHAR(t)
	conn, err := net.Dial("tcp", startTestProxy(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	fmt.Fprintf(conn, "POST %s/up HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", up.URL, size)
	chunk := make([]byte, size/2)
	conn.Write(chunk) //nolint:errcheck
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	time.Sleep(20 * time.Millisecond) // the response has begun; now the rest
	conn.Write(chunk)                 //nolint:errcheck
	if n := <-read; n != size {
		t.Errorf("the upstream read %d of %d bytes", n, size)
	}
	if body, err := readAll(resp, nil); err != nil || body != "early" {
		t.Errorf("%q %v", body, err)
	}
	if e := waitExchanges(t, rec, 1)[0]; e.Request.Cut != nil {
		t.Errorf("request cut: %+v", e.Request.Cut)
	}
}

// --map to a cleartext server sent HTTP/2 requests over HTTP/1.1, which a
// gRPC server does not speak.
func TestMapKeepsCleartextHTTP2(t *testing.T) {
	proto := make(chan int, 1)
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Protocols: p, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proto <- r.ProtoMajor })}
	go srv.Serve(ln) //nolint:errcheck
	defer srv.Close()
	useRules(t, nil, nil, []string{"grpc.example.test => http://" + ln.Addr().String()})
	captureText(t)

	conn, _ := connectThrough(t, "grpc.example.test:80")
	cp := new(http.Protocols)
	cp.SetUnencryptedHTTP2(true)
	c := &http.Client{Transport: &http.Transport{Protocols: cp, DialContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}}
	resp, err := c.Get("http://grpc.example.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := <-proto; got != 2 {
		t.Errorf("the upstream saw HTTP/%d", got)
	}
}

// A replay of a request that is never answered must not stop the server from
// answering others.
func TestMCPReplayDoesNotBlock(t *testing.T) {
	stop := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stop }))
	defer up.Close()
	defer close(stop)
	dir := filepath.Join(t.TempDir(), "s")
	os.Mkdir(dir, 0o700) //nolint:errcheck
	f := filepath.Join(dir, "x.ndjson")
	os.WriteFile(f, []byte(`{"v":4,"id":1,"time":"2026-01-01T00:00:00Z","kind":"http","method":"GET","url":"`+up.URL+`/","status":200,"duration_ms":1,"request":{"headers":{}},"response":{"headers":{}}}`+"\n"), 0o600) //nolint:errcheck
	captureText(t)
	start := time.Now()
	res := mcpCall(t, mcpTools(true),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"replay_exchange","arguments":{"session":`+jsonStr(f)+`,"id":1,"timeout_sec":1}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if len(res) != 2 || res[0]["id"] != float64(2) {
		t.Fatalf("ping was not answered first: %v", res)
	}
	if txt, isErr := toolText(t, res[1]); !isErr || !strings.Contains(txt, "within 1s") {
		t.Errorf("%q", txt)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
}
