package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// D17a: when the upstream rejects the WebSocket upgrade with a non-101 response
// that carries a body, the client must receive that body intact (previously it
// was closed and dropped before forwarding, so the client got an empty reply).
func TestSpliceWebSocket_RejectBodyReachesClient(t *testing.T) {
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

	const bodyText = `{"error":"forbidden: bad token WSBODYMARK"}`
	go func() {
		defer upstreamConn.Close()
		ubuf := bufio.NewReader(upstreamConn)
		http.ReadRequest(ubuf) //nolint:errcheck
		resp := "HTTP/1.1 403 Forbidden\r\n" +
			"Content-Type: application/json\r\n" +
			"Content-Length: " + itoaLen(bodyText) + "\r\n\r\n" + bodyText
		upstreamConn.Write([]byte(resp)) //nolint:errcheck
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		spliceWebSocket(proxyUpConn, req, proxyClientConn, bw, br, 0, nil, nil, nil)
	}()

	cbuf := bufio.NewReader(clientConn)
	resp, err := http.ReadResponse(cbuf, nil)
	if err != nil {
		t.Fatalf("client read response: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(got) != bodyText {
		t.Fatalf("client body = %q, want %q", got, bodyText)
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("splice timed out")
	}
}

func itoaLen(s string) string {
	n := len(s)
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
