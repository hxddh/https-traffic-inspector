package exchange

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TraceMeta holds the ids that find a request in the server's own logs and
// traces.
type TraceMeta struct {
	TraceID   string `json:"trace_id,omitempty"`
	SpanID    string `json:"span_id,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

// CachePolicy says whether a response may be cached, and why.
type CachePolicy struct {
	Control   string `json:"control,omitempty"`   // Cache-Control as sent
	Validator string `json:"validator,omitempty"` // "etag", "last-modified" or both
	Verdict   string `json:"verdict"`
}

// CookieMeta describes a cookie a response sets, without its value.
type CookieMeta struct {
	Name     string `json:"name"`
	Domain   string `json:"domain,omitempty"`
	Path     string `json:"path,omitempty"`
	SameSite string `json:"same_site,omitempty"`
	Secure   bool   `json:"secure,omitempty"`
	HTTPOnly bool   `json:"http_only,omitempty"`
	Expires  string `json:"expires,omitempty"` // as sent; "" for a session cookie
	// Problem is why a browser would reject the cookie.
	Problem string `json:"problem,omitempty"`
}

const maxCookies = 20

// addDerived fills the fields of m that come from the URL and headers alone.
// They hold no secrets and survive --redact, so they can be computed for a
// record made before they existed. respH is nil when there was no response.
func (m *SemanticMeta) addDerived(method, rawURL string, reqH, respH http.Header, status int) {
	if m.Trace == nil {
		m.Trace = ExtractTrace(reqH, respH)
	}
	if respH == nil {
		return
	}
	if m.CachePolicy == nil {
		m.CachePolicy = cachePolicy(method, status, reqH, respH)
	}
	if m.Cookies == nil {
		m.Cookies = cookies(rawURL, respH)
	}
	if m.ServerTiming == nil {
		m.ServerTiming = ParseServerTiming(respH.Values("Server-Timing"))
	}
}

func (m *SemanticMeta) empty() bool {
	return m.Auth == nil && m.RateLimit == nil && m.Cache == "" && m.CORS == nil && m.GraphQLOp == "" &&
		m.ServerTiming == nil && m.Trace == nil && m.CachePolicy == nil && m.Cookies == nil && m.RPCMethod == ""
}

// ExtractTrace reads the W3C, B3 and AWS X-Ray trace headers of a request,
// and the request id the server answered with (or, failing that, the one the
// client sent). It returns nil when there is none.
func ExtractTrace(reqH, respH http.Header) *TraceMeta {
	var t TraceMeta
	if f := strings.Split(strings.TrimSpace(reqH.Get("Traceparent")), "-"); len(f) >= 4 && len(f[1]) == 32 && len(f[2]) == 16 {
		t.TraceID, t.SpanID = f[1], f[2]
	}
	if t.TraceID == "" {
		t.TraceID, t.SpanID = safeClaim(reqH.Get("X-B3-Traceid")), safeClaim(reqH.Get("X-B3-Spanid"))
	}
	if f := strings.Split(reqH.Get("B3"), "-"); t.TraceID == "" && len(f) >= 2 {
		t.TraceID, t.SpanID = safeClaim(f[0]), safeClaim(f[1])
	}
	for _, h := range []http.Header{reqH, respH} {
		if t.TraceID != "" {
			break
		}
		for _, p := range strings.Split(h.Get("X-Amzn-Trace-Id"), ";") {
			if id, ok := strings.CutPrefix(strings.TrimSpace(p), "Root="); ok {
				t.TraceID = safeClaim(id)
			}
		}
	}
	for _, h := range []http.Header{respH, reqH} {
		for _, k := range []string{"X-Request-Id", "Request-Id", "X-Amzn-Requestid", "X-Amz-Request-Id", "X-Correlation-Id", "X-Ms-Request-Id", "X-Github-Request-Id", "Cf-Ray"} {
			if v := h.Get(k); v != "" && t.RequestID == "" {
				t.RequestID = clip(strings.TrimSpace(v), 128)
			}
		}
	}
	if t == (TraceMeta{}) {
		return nil
	}
	return &t
}

// Is reports whether id is one of t's ids.
func (t *TraceMeta) Is(id string) bool {
	return t != nil && id != "" && (strings.EqualFold(t.TraceID, id) || strings.EqualFold(t.SpanID, id) || strings.EqualFold(t.RequestID, id))
}

func cachePolicy(method string, status int, reqH, h http.Header) *CachePolicy {
	if (method != http.MethodGet && method != http.MethodHead) || status < 200 || status >= 500 {
		return nil
	}
	control := strings.Join(h.Values("Cache-Control"), ", ")
	expires := h.Get("Expires")
	var val []string
	if h.Get("Etag") != "" {
		val = append(val, "etag")
	}
	if h.Get("Last-Modified") != "" {
		val = append(val, "last-modified")
	}
	if control == "" && expires == "" && len(val) == 0 {
		return nil
	}
	p := &CachePolicy{Control: clip(control, 200), Validator: strings.Join(val, "+")}
	dir := map[string]string{}
	for _, d := range strings.Split(control, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(d), "=")
		dir[strings.ToLower(k)] = strings.Trim(v, `"`)
	}
	has := func(k string) bool { _, ok := dir[k]; return ok }
	revalidate := "refetched every time: no validator to revalidate with"
	if len(val) > 0 {
		revalidate = "stored, but revalidated on every use"
	}
	maxAge, ageErr := strconv.Atoi(dir["max-age"])
	switch {
	case has("no-store"):
		p.Verdict = "not cacheable: no-store"
	case strings.TrimSpace(h.Get("Vary")) == "*":
		p.Verdict = "not reusable: Vary: *"
	case has("no-cache"):
		p.Verdict = revalidate + " (no-cache)"
	case has("max-age") && ageErr == nil && maxAge > 0:
		p.Verdict = "fresh for " + (time.Duration(maxAge) * time.Second).String()
	case has("max-age"):
		p.Verdict = revalidate + " (max-age=0)"
	case expires != "":
		date, err := http.ParseTime(h.Get("Date"))
		at, err2 := http.ParseTime(expires)
		switch {
		case err2 != nil:
			p.Verdict = revalidate + " (Expires is not a date)"
		case err == nil && !at.After(date):
			p.Verdict = revalidate + " (Expires has passed)"
		default:
			p.Verdict = "fresh until " + at.UTC().Format(time.RFC3339)
		}
	case h.Get("Last-Modified") != "":
		p.Verdict = "no explicit lifetime: caches may guess one from Last-Modified"
	default:
		p.Verdict = revalidate + " (no explicit lifetime)"
	}
	if has("private") && !has("no-store") {
		p.Verdict += "; browser only (private)"
	}
	return p
}

// setCookie is one Set-Cookie header, split into its parts.
type setCookie struct {
	name, value string
	attrs       map[string]string // lower-case names
}

func parseSetCookie(v string) (setCookie, bool) {
	pair, rest, _ := strings.Cut(v, ";")
	name, val, ok := strings.Cut(pair, "=")
	name = strings.TrimSpace(name)
	if !ok || name == "" {
		return setCookie{}, false
	}
	c := setCookie{name: name, value: strings.TrimSpace(val), attrs: map[string]string{}}
	for _, a := range strings.Split(rest, ";") {
		k, av, _ := strings.Cut(strings.TrimSpace(a), "=")
		if k != "" {
			c.attrs[strings.ToLower(k)] = strings.TrimSpace(av)
		}
	}
	return c, true
}

func (c setCookie) has(k string) bool { _, ok := c.attrs[k]; return ok }

func cookies(rawURL string, h http.Header) []CookieMeta {
	var out []CookieMeta
	u, err := url.Parse(rawURL)
	if err != nil {
		u = &url.URL{}
	}
	for _, v := range h.Values("Set-Cookie") {
		c, ok := parseSetCookie(v)
		if !ok {
			continue
		}
		m := CookieMeta{Name: clip(c.name, 100), Domain: clip(c.attrs["domain"], 100), Path: clip(c.attrs["path"], 100), SameSite: clip(c.attrs["samesite"], 20),
			Secure: c.has("secure"), HTTPOnly: c.has("httponly"), Expires: clip(c.attrs["expires"], 40)}
		if a := c.attrs["max-age"]; a != "" {
			m.Expires = "max-age=" + clip(a, 20)
		}
		m.Problem = cookieProblem(c, u)
		if out = append(out, m); len(out) == maxCookies {
			break
		}
	}
	return out
}

// cookieProblem is why a browser would reject a cookie set by u (RFC 6265bis).
func cookieProblem(c setCookie, u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	local := host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "127.0.0.1" || host == "::1"
	domain := strings.ToLower(strings.TrimPrefix(c.attrs["domain"], "."))
	name := strings.ToLower(c.name)
	switch {
	case strings.EqualFold(c.attrs["samesite"], "none") && !c.has("secure"):
		return "SameSite=None requires Secure"
	case strings.HasPrefix(name, "__secure-") && !c.has("secure"):
		return "the __Secure- prefix requires Secure"
	case strings.HasPrefix(name, "__host-") && (!c.has("secure") || c.attrs["path"] != "/" || domain != ""):
		return "the __Host- prefix requires Secure, Path=/ and no Domain"
	case c.has("secure") && u.Scheme == "http" && !local:
		return "a Secure cookie cannot be set over http"
	case domain != "" && host != "" && host != domain && !strings.HasSuffix(host, "."+domain):
		return "Domain does not cover the host that set it"
	}
	return ""
}
