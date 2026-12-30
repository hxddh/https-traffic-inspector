package exchange

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hxddh/https-traffic-inspector/v5/internal/body"
)

// HAR (HTTP Archive 1.2) conversion, for "httpmon query --format har": a
// session's exchanges, opened in a browser's developer tools or any HAR
// viewer.

// HARNameValue is a header, query parameter or cookie.
type HARNameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HARCookie is a cookie sent or set.
type HARCookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Path     string `json:"path,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Expires  string `json:"expires,omitempty"`
	HTTPOnly bool   `json:"httpOnly,omitempty"`
	Secure   bool   `json:"secure,omitempty"`
	SameSite string `json:"sameSite,omitempty"`
}

// HARPostData is a request body.
type HARPostData struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
	Encoding string `json:"_encoding,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

// HARContent is a response body.
type HARContent struct {
	Size     int64  `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

// HARRequest is an entry's request.
type HARRequest struct {
	Method      string         `json:"method"`
	URL         string         `json:"url"`
	HTTPVersion string         `json:"httpVersion"`
	Headers     []HARNameValue `json:"headers"`
	QueryString []HARNameValue `json:"queryString"`
	Cookies     []HARCookie    `json:"cookies"`
	PostData    *HARPostData   `json:"postData,omitempty"`
	HeadersSize int            `json:"headersSize"`
	BodySize    int64          `json:"bodySize"`
}

// HARResponse is an entry's response.
type HARResponse struct {
	Status      int            `json:"status"`
	StatusText  string         `json:"statusText"`
	HTTPVersion string         `json:"httpVersion"`
	Headers     []HARNameValue `json:"headers"`
	Cookies     []HARCookie    `json:"cookies"`
	Content     HARContent     `json:"content"`
	RedirectURL string         `json:"redirectURL"`
	HeadersSize int            `json:"headersSize"`
	BodySize    int64          `json:"bodySize"`
	// Non-standard fields, prefixed "_" as the spec allows. Chrome DevTools
	// reads _error for a request that failed.
	Error    string         `json:"_error,omitempty"`
	Trailers []HARNameValue `json:"_trailers,omitempty"`
	// Cut is set when the response body stopped before its end.
	Cut *BodyCut `json:"_cut,omitempty"`
}

// HARTimings are an entry's phases in milliseconds.
type HARTimings struct {
	// Blocked is time not accounted for by the other phases (queueing, and
	// the proxy's own work), so the phases add up to the entry's time.
	Blocked float64 `json:"blocked,omitempty"`
	DNS     float64 `json:"dns,omitempty"`
	Connect float64 `json:"connect,omitempty"`
	SSL     float64 `json:"ssl,omitempty"`
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
}

// HARTLS is an entry's upstream TLS state (a non-standard "_tls" field).
type HARTLS struct {
	Protocol  string    `json:"protocol,omitempty"`
	Cipher    string    `json:"cipher,omitempty"`
	ALPN      string    `json:"alpn,omitempty"`
	Resumed   bool      `json:"resumed,omitempty"`
	Subject   string    `json:"subjectName,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	SANs      []string  `json:"sanList,omitempty"`
	ValidFrom string    `json:"validFrom,omitempty"`
	ValidTo   string    `json:"validTo,omitempty"`
	Chain     []CertRef `json:"chain,omitempty"`
}

// HARWSMessage is one WebSocket message in the form Chrome DevTools exports
// and imports.
type HARWSMessage struct {
	Type   string  `json:"type"` // "send" or "receive"
	Time   float64 `json:"time"` // seconds since the epoch
	Opcode int     `json:"opcode"`
	Data   string  `json:"data"`
}

// HAREntry is one exchange.
type HAREntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            float64     `json:"time"`
	Request         HARRequest  `json:"request"`
	Response        HARResponse `json:"response"`
	Cache           struct{}    `json:"cache"`
	Timings         HARTimings  `json:"timings"`
	ServerIPAddress string      `json:"serverIPAddress,omitempty"`
	Connection      string      `json:"connection,omitempty"`
	// TLS is the negotiated upstream TLS state and the certificate the
	// server presented, when the connection used TLS.
	TLS          *HARTLS        `json:"_tls,omitempty"`
	ResourceType string         `json:"_resourceType,omitempty"`
	WSMessages   []HARWSMessage `json:"_webSocketMessages,omitempty"`
}

// HARTruncatedComment marks a body HAR holds only a prefix of.
const HARTruncatedComment = "httpmon: body truncated; only a prefix was captured"

// HARLog is a whole HAR file.
type HARLog struct {
	Log struct {
		Version string            `json:"version"`
		Creator map[string]string `json:"creator"`
		Entries []HAREntry        `json:"entries"`
	} `json:"log"`
}

// WriteHAR writes the exchanges as a HAR file.
func WriteHAR(w io.Writer, version string, list []*Exchange) error {
	h := NewHARStream(w, version)
	for _, e := range list {
		h.Add(e)
	}
	return h.Close()
}

// ToHAR converts one exchange. Bodies come from the raw bytes a session
// keeps, with any Content-Encoding removed; without them, from the rendering.
func ToHAR(e *Exchange) HAREntry {
	h := HAREntry{
		StartedDateTime: harTime(e.Time),
		Time:            e.DurationMs,
		Request: HARRequest{
			Method:      e.Method,
			URL:         e.URL,
			HTTPVersion: protoOr(e.Request.Proto),
			Headers:     harHeaders(e.Request.Headers),
			QueryString: harQuery(e.URL),
			Cookies:     harCookies(e.Request.Headers.HTTP()),
			HeadersSize: -1,
		},
		Response: HARResponse{
			Headers:     []HARNameValue{},
			Cookies:     []HARCookie{},
			Content:     HARContent{MimeType: "x-unknown"},
			HeadersSize: -1,
			BodySize:    -1,
		},
		Timings: harTimings(e),
	}
	if e.Conn != nil {
		if e.Conn.ID > 0 {
			h.Connection = fmt.Sprint(e.Conn.ID)
		}
		if host, _, err := net.SplitHostPort(e.Conn.RemoteAddr); err == nil && host != "" {
			h.ServerIPAddress = host
		} else if ip := net.ParseIP(strings.Trim(e.Conn.RemoteAddr, "[]")); ip != nil {
			h.ServerIPAddress = ip.String()
		}
		if c := e.Conn; c.TLSVersion != "" || c.CertSubject != "" {
			h.TLS = &HARTLS{
				Protocol: c.TLSVersion, Cipher: c.CipherSuite, ALPN: c.ALPN, Resumed: c.TLSResumed,
				Subject: c.CertSubject, Issuer: c.CertIssuer, SANs: c.CertSANs,
				ValidFrom: c.CertNotBefore, ValidTo: c.CertNotAfter, Chain: c.CertChain,
			}
		}
	}
	if b := e.Request.Body; b != nil {
		h.Request.BodySize = b.Size
		if text, enc, trunc, ok := harBody(e.Request.Headers, b); ok {
			mt := b.ContentType
			if mt == "" {
				mt = "application/octet-stream"
			}
			h.Request.PostData = &HARPostData{MimeType: mt, Text: text, Encoding: enc}
			if trunc {
				h.Request.PostData.Comment = HARTruncatedComment
			}
		}
	}
	if e.Error != nil {
		h.Response.Error = e.Error.Kind + ": " + e.Error.Message
		if e.Error.Phase != "" && e.Error.Phase != e.Error.Kind {
			h.Response.Error = e.Error.Kind + " during " + e.Error.Phase + ": " + e.Error.Message
		}
		return h
	}
	r := e.Response
	if r == nil {
		return h
	}
	h.Response.Cut = r.Cut
	h.Response.Status = e.Status
	h.Response.StatusText = e.StatusText
	h.Response.HTTPVersion = protoOr(r.Proto)
	h.Response.Headers = harHeaders(r.Headers)
	h.Response.Cookies = harSetCookies(r.Headers.HTTP())
	if loc := r.Headers.HTTP().Get("Location"); loc != "" {
		h.Response.RedirectURL = loc
	}
	if len(r.Trailers) > 0 {
		h.Response.Trailers = harHeaders(r.Trailers)
	}
	if b := r.Body; b != nil {
		h.Response.BodySize = b.Size
		mt := b.ContentType
		if mt == "" {
			mt = "application/octet-stream"
		}
		h.Response.Content.MimeType = mt
		if text, enc, trunc, ok := harBody(r.Headers, b); ok {
			h.Response.Content.Text, h.Response.Content.Encoding = text, enc
			h.Response.Content.Size = int64(decodedLen(text, enc))
			if trunc {
				h.Response.Content.Comment = HARTruncatedComment
			}
		}
	} else {
		h.Response.BodySize = 0
	}
	if e.WebSocket != nil {
		h.ResourceType = "websocket"
		for _, m := range e.WebSocket.Messages {
			typ := "receive"
			if m.From == "client" {
				typ = "send"
			}
			data := m.Base64
			switch {
			case m.Type == "close":
				data = m.CloseReason
			case m.Text != nil:
				data = *m.Text
			}
			h.WSMessages = append(h.WSMessages, HARWSMessage{
				Type: typ, Time: harEpoch(m.Time), Opcode: wsOpcode(m.Type), Data: data,
			})
		}
	}
	return h
}

// harCookies lists the cookies a request sent.
func harCookies(h http.Header) []HARCookie {
	out := []HARCookie{}
	for _, line := range h.Values("Cookie") {
		for _, p := range strings.Split(line, ";") {
			if name, v, ok := strings.Cut(strings.TrimSpace(p), "="); ok && name != "" {
				out = append(out, HARCookie{Name: name, Value: v})
			}
		}
	}
	return out
}

// harSetCookies lists the cookies a response set.
func harSetCookies(h http.Header) []HARCookie {
	out := []HARCookie{}
	for _, v := range h.Values("Set-Cookie") {
		c, ok := parseSetCookie(v)
		if !ok {
			continue
		}
		hc := HARCookie{Name: c.name, Value: c.value, Path: c.attrs["path"], Domain: c.attrs["domain"],
			Secure: c.has("secure"), HTTPOnly: c.has("httponly"), SameSite: c.attrs["samesite"]}
		if t, err := http.ParseTime(c.attrs["expires"]); err == nil {
			hc.Expires = t.UTC().Format(time.RFC3339)
		}
		out = append(out, hc)
	}
	return out
}

func protoOr(p string) string {
	if p == "" {
		return "HTTP/1.1"
	}
	return p
}

// harTimings maps phase timings to HAR's. In HAR, connect includes the TLS
// handshake (ssl is reported separately but is part of connect), and the
// phases other than ssl add up to the entry's time; what no phase accounts
// for is reported as blocked.
func harTimings(e *Exchange) HARTimings {
	t := e.Timings
	if t == nil {
		return HARTimings{Wait: e.DurationMs}
	}
	h := HARTimings{
		DNS:     t.DNSMs,
		Connect: t.TCPMs + t.TLSMs,
		SSL:     t.TLSMs,
		Send:    t.SendMs,
		Wait:    t.WaitMs,
		Receive: t.RecvMs,
	}
	if e.WebSocket != nil {
		// The phases are the handshake's; the rest is the open connection.
		h.Receive = max(0, e.DurationMs-(h.DNS+h.Connect+h.Send+h.Wait))
	}
	if rest := e.DurationMs - (h.DNS + h.Connect + h.Send + h.Wait + h.Receive); rest >= 0.001 {
		h.Blocked = math.Round(rest*1000) / 1000
	}
	return h
}

// harBody is a body's decoded bytes as HAR text: verbatim when valid UTF-8,
// base64 otherwise.
func harBody(headers Headers, b *body.Rendered) (text, encoding string, truncated, ok bool) {
	if b.Raw != nil {
		raw, err := b.Raw.Bytes()
		if err == nil {
			truncated = b.Raw.Truncated
			if ce := headers.HTTP().Get("Content-Encoding"); len(body.SplitEncodings(ce)) > 0 {
				if res, err := body.Decompress(ce, raw); err == nil {
					raw, truncated = res.Data, truncated || res.Truncated
				}
			}
			if utf8.Valid(raw) {
				return string(raw), "", truncated, true
			}
			return base64.StdEncoding.EncodeToString(raw), "base64", truncated, true
		}
	}
	// No raw bytes: the rendering is the best there is.
	switch {
	case b.Text != nil:
		return *b.Text, "", b.Truncated, true
	case b.JSON != nil:
		j, err := json.Marshal(b.JSON)
		if err == nil {
			return string(j), "", b.Truncated, true
		}
	}
	return "", "", false, false
}

func decodedLen(text, enc string) int {
	if enc == "base64" {
		return base64.StdEncoding.DecodedLen(len(text))
	}
	return len(text)
}

func harHeaders(h Headers) []HARNameValue {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]HARNameValue, 0, len(h))
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, HARNameValue{Name: k, Value: v})
		}
	}
	return out
}

func harQuery(raw string) []HARNameValue {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return []HARNameValue{}
	}
	vals, _ := url.ParseQuery(u.RawQuery)
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]HARNameValue, 0, len(vals))
	for _, k := range keys {
		for _, v := range vals[k] {
			out = append(out, HARNameValue{Name: k, Value: v})
		}
	}
	return out
}

func parseTime(s string) (time.Time, bool) {
	for _, layout := range []string{"2006-01-02T15:04:05.000Z07:00", time.RFC3339Nano} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func harTime(s string) string {
	if t, ok := parseTime(s); ok {
		return t.UTC().Format(time.RFC3339Nano)
	}
	return s
}

func harEpoch(s string) float64 {
	if t, ok := parseTime(s); ok {
		return float64(t.UnixNano()) / 1e9
	}
	return 0
}

func wsOpcode(typ string) int {
	switch strings.ToLower(typ) {
	case "text":
		return 1
	case "binary":
		return 2
	case "close":
		return 8
	case "ping":
		return 9
	case "pong":
		return 10
	}
	return 0
}

// HARStream writes a HAR file one entry at a time, so a large session is
// never held in memory.
type HARStream struct {
	w   io.Writer
	n   int
	err error
}

// NewHARStream writes the HAR preamble.
func NewHARStream(w io.Writer, version string) *HARStream {
	creator, _ := json.Marshal(map[string]string{"name": "httpmon", "version": version})
	s := &HARStream{w: w}
	_, s.err = fmt.Fprintf(w, "{\n  \"log\": {\n    \"version\": \"1.2\",\n    \"creator\": %s,\n    \"entries\": [", creator)
	return s
}

// Add writes one exchange.
func (s *HARStream) Add(e *Exchange) {
	if s.err != nil {
		return
	}
	b, err := json.MarshalIndent(ToHAR(e), "      ", "  ")
	if err != nil {
		s.err = err
		return
	}
	sep := ",\n      "
	if s.n == 0 {
		sep = "\n      "
	}
	if _, s.err = io.WriteString(s.w, sep); s.err == nil {
		_, s.err = s.w.Write(b)
	}
	s.n++
}

// Close writes the closing brackets and reports any write error.
func (s *HARStream) Close() error {
	if s.err != nil {
		return s.err
	}
	end := "\n    ]\n  }\n}\n"
	if s.n == 0 {
		end = "]\n  }\n}\n"
	}
	_, s.err = io.WriteString(s.w, end)
	return s.err
}
