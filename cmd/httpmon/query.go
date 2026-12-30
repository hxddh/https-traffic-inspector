package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/hxddh/https-traffic-inspector/v5/internal/body"
	"github.com/hxddh/https-traffic-inspector/v5/internal/exchange"
	"github.com/hxddh/https-traffic-inspector/v5/internal/session"
	"github.com/hxddh/https-traffic-inspector/v5/internal/store"
	"github.com/hxddh/https-traffic-inspector/v5/internal/textsafe"
)

// ---- httpmon query ----
//
// A record holds every exchange with its raw bytes, which makes it large: it
// is for replay, not for reading. query is how it is read -- an overview
// first, then any single exchange or body in full, at whatever cost the
// reader chooses.

type queryFilter struct {
	after  int // only ids above this (--wait)
	id     int
	status *exchange.FailOn // reuses the --fail-on vocabulary: 5xx, 404, error
	method string
	url    string
	errors bool
	grep   *regexp.Regexp
	rule   bool
	trace  string // a trace, span or request id
}

// needsRecord reports whether matching takes more than the index holds.
func (q *queryFilter) needsRecord() bool {
	return q.grep != nil || q.trace != "" || q.status.MatchCut() || q.status.MatchIncomplete()
}

func (q *queryFilter) match(e *exchange.Exchange) bool {
	switch {
	case q.after > 0 && e.ID <= q.after:
		return false
	case q.id != 0 && e.ID != q.id:
		return false
	case q.method != "" && !strings.EqualFold(e.Method, q.method):
		return false
	case q.url != "" && !strings.Contains(strings.ToLower(e.URL), strings.ToLower(q.url)):
		return false
	case q.errors && e.Error == nil:
		return false
	case q.status != nil && !q.status.Match(e):
		return false
	case q.rule && e.Rule == "":
		return false
	case q.trace != "" && !traceOf(e).Is(q.trace):
		return false
	case q.grep != nil && !grepExchange(e, q.grep):
		return false
	}
	return true
}

func traceOf(e *exchange.Exchange) *exchange.TraceMeta {
	if e.Response == nil {
		return exchange.ExtractTrace(e.Request.Headers.HTTP(), nil)
	}
	return exchange.ExtractTrace(e.Request.Headers.HTTP(), e.Response.Headers.HTTP())
}

// grepExchange searches an exchange's URL, headers and decoded bodies.
func grepExchange(e *exchange.Exchange, re *regexp.Regexp) bool {
	if re.MatchString(e.URL) {
		return true
	}
	headers := func(h exchange.Headers) bool {
		for k, vs := range h {
			for _, v := range vs {
				if re.MatchString(k + ": " + v) {
					return true
				}
			}
		}
		return false
	}
	bodyMatch := func(h exchange.Headers, b *body.Rendered) bool {
		if b == nil {
			return false
		}
		if b.Raw != nil {
			if raw, err := b.Raw.Bytes(); err == nil {
				dec, _ := decodeContent(h.HTTP().Get("Content-Encoding"), raw, b.Raw.Truncated)
				return re.Match(dec)
			}
		}
		if b.Text != nil {
			return re.MatchString(*b.Text)
		}
		if b.JSON != nil {
			j, _ := json.Marshal(b.JSON)
			return re.Match(j)
		}
		if b.Stream != nil && re.MatchString(b.Stream.Assembled+" "+b.Stream.Error) {
			return true
		}
		for _, p := range b.Parts {
			if re.MatchString(p.Name + " " + p.Filename + " " + p.Value) {
				return true
			}
		}
		return false
	}
	if headers(e.Request.Headers) || bodyMatch(e.Request.Headers, e.Request.Body) {
		return true
	}
	if r := e.Response; r != nil && (headers(r.Headers) || bodyMatch(r.Headers, r.Body)) {
		return true
	}
	if e.Error != nil && re.MatchString(e.Error.Message) {
		return true
	}
	if e.AppError != nil && re.MatchString(e.AppError.Kind+" "+e.AppError.Message) {
		return true
	}
	if e.WebSocket != nil {
		for _, m := range e.WebSocket.Messages {
			if m.Text != nil && re.MatchString(*m.Text) {
				return true
			}
		}
	}
	return false
}

func cmdQuery(args []string) int {
	fs := flag.NewFlagSet("httpmon query", flag.ContinueOnError)
	var out outputFlags
	out.register(fs)
	var q queryFilter
	fs.IntVar(&q.id, "id", 0, "only the exchange with this id")
	status := fs.String("status", "", "only exchanges matching these statuses: classes (5xx), codes (404), error, app_error or cut, comma-separated")
	fs.StringVar(&q.method, "method", "", "only this method")
	fs.StringVar(&q.url, "url", "", "only URLs containing this text (case-insensitive)")
	fs.BoolVar(&q.errors, "error", false, "only exchanges that got no response")
	fs.BoolVar(&q.rule, "rule", false, "only exchanges a --mock, --fault, --map or --header rule touched")
	fs.StringVar(&q.trace, "trace", "", "only exchanges with this trace, span or request id")
	grep := fs.String("grep", "", "only exchanges whose URL, headers or decoded bodies match this regular expression ((?i) for any case)")
	live := fs.Bool("live", false, "also list the session's exchanges still in flight")
	diagnose := fs.Bool("diagnose", false, "summarise failures, HTTP-200 soft errors, latency bottlenecks and causal anomalies")
	bodyFlag := fs.String("body", "", "print one exchange's decoded body in full: request or response (needs --id)")
	format := fs.String("format", "summary", "output format: summary | json | text | curl | har (default text with --id)")
	maxBody := fs.Int("max-body", 4000, "approximate max bytes of each body shown")
	follow := fs.Bool("follow", false, "keep reading as exchanges are added to the session")
	show := fs.Bool("show-secrets", false, "show credentials instead of masking them")
	wait := fs.Bool("wait", false, "wait for the first new exchange that matches the filters, print it and exit (4 on timeout)")
	timeout := fs.Duration("timeout", 30*time.Second, "how long --wait waits")
	afterID := fs.Int("after", -1, "with --wait, also consider exchanges after this id that already happened (default: only new ones)")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `Usage: httpmon query <session> [filters] [options]

Reads a session: a name (see "httpmon sessions"), a session directory, an
exchanges file, or "-" for stdin. Without filters it lists every exchange,
one line each; --id N shows one exchange in full, and --id N --body response
prints its decoded body. --format curl prints commands that send the
requests again; --format har writes a HAR file for a browser's developer
tools.

Options:
`)
		fs.PrintDefaults()
	}
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return flagErr(err)
	}
	if len(pos) != 1 {
		fs.Usage()
		return 1
	}
	if *status != "" {
		f, err := exchange.ParseFailOn(*status)
		if err != nil {
			fmt.Fprintf(os.Stderr, "httpmon query: %s\n", strings.Replace(err.Error(), "--fail-on", "--status", 1))
			return 1
		}
		q.status = f
	}
	if *grep != "" {
		re, err := regexp.Compile(*grep)
		if err != nil {
			fmt.Fprintf(os.Stderr, "httpmon query: --grep: %v\n", err)
			return 1
		}
		q.grep = re
	}
	if *bodyFlag != "" && *bodyFlag != "request" && *bodyFlag != "response" {
		fmt.Fprintf(os.Stderr, "httpmon query: --body must be request or response\n")
		return 1
	}
	if *bodyFlag != "" && q.id == 0 {
		fmt.Fprintf(os.Stderr, "httpmon query: --body needs --id\n")
		return 1
	}
	// One exchange is asked for to be read in full: unless a format was
	// chosen, show it as text rather than as its one-line summary.
	formatSet := false
	fs.Visit(func(f *flag.Flag) { formatSet = formatSet || f.Name == "format" })
	if q.id != 0 && !formatSet {
		*format = "text"
	}
	switch *format {
	case "summary", "json", "text", "curl", "har":
	default:
		fmt.Fprintf(os.Stderr, "httpmon query: unknown --format %q (want summary, json, text, curl or har)\n", *format)
		return 1
	}
	if *format == "har" && (*follow || *wait || *diagnose) {
		fmt.Fprintf(os.Stderr, "httpmon query: --format har cannot be used with --follow, --wait or --diagnose\n")
		return 1
	}
	if *wait && (*follow || *bodyFlag != "" || pos[0] == "-") {
		fmt.Fprintf(os.Stderr, "httpmon query: --wait reads a session, and cannot be used with --follow or --body\n")
		return 1
	}
	if *diagnose && (*follow || *wait || *bodyFlag != "") {
		fmt.Fprintf(os.Stderr, "httpmon query: --diagnose cannot be used with --follow, --wait or --body\n")
		return 1
	}
	if *maxBody <= 0 {
		fmt.Fprintf(os.Stderr, "httpmon query: --max-body must be greater than 0\n")
		return 1
	}
	displayMaxBody = *maxBody
	showSecrets = *show

	w, err := out.open(os.Stdout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "httpmon query: %v\n", err)
		return 1
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	defer signal.Stop(stop)

	var digest exchange.Digest
	var diagList []*exchange.Exchange
	var harOut *exchange.HARStream
	if *format == "har" {
		harOut = exchange.NewHARStream(w, version)
	}
	matched, bad := 0, 0
	handle := func(e *exchange.Exchange) bool {
		if !q.match(e) {
			return true
		}
		matched++
		if *diagnose {
			e.Identify()
			prepareForDisplay(e)
			diagList = append(diagList, e)
			return true
		}
		if *bodyFlag != "" {
			bad += writeBody(w, e, *bodyFlag)
			return false
		}
		switch *format {
		case "curl":
			emitText(curlForExchange(e) + "\n\n")
			return !*wait
		case "har":
			maskForExport(e)
			harOut.Add(e)
			return true
		}
		prepareForDisplay(e)
		digest.Add(e)
		switch *format {
		case "summary":
			emitText(textsafe.Line(e.SummaryLine()) + "\n")
		case "json":
			emitJSON(e)
		case "text":
			emitText(renderExchangeText(e))
		}
		// --wait ends at the first match.
		return !*wait
	}

	if pos[0] == "-" {
		err = readRecords(os.Stdin, *follow, stop, handle)
	} else {
		var st *store.Store
		var want func(int) bool
		if q.id != 0 && !*follow && !*wait {
			id := q.id
			want = func(n int) bool { return n == id }
		}
		st, err = openStoreOnly(pos[0], want)
		if err != nil {
			fmt.Fprintf(os.Stderr, "httpmon query: %v\n", err)
			return 1
		}
		defer st.Close()
		switch {
		case *wait:
			after := *afterID
			if after < 0 {
				after = st.MaxID()
			}
			q.after = after
			var timedOut bool
			timedOut, err = waitFor(st, &q, *timeout, stop, handle)
			if err == nil && timedOut {
				fmt.Fprintf(os.Stderr, "httpmon query: no matching exchange within %s\n", *timeout)
				return exitWaitTimeout
			}
			if err == nil && matched == 0 {
				return 1 // interrupted
			}
		default:
			err = eachMatching(st, &q, *format == "summary" && !*diagnose && !q.needsRecord() && !showSecrets && *bodyFlag == "",
				func(line string, light *exchange.Exchange) {
					matched++
					digest.Add(light)
					emitText(textsafe.Line(line) + "\n")
				}, handle)
			if err == nil && *follow {
				path, end := st.Tail()
				_, err = followFrom(st.Dir, path, end, stop, nil, nil, handle)
			}
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "httpmon query: %v\n", err)
		return 1
	}
	if *diagnose {
		diag := exchange.Diagnose(diagList)
		if *format == "json" {
			emitJSON(diag)
		} else {
			emitText(sanitizeLines(diag.String()))
		}
		return 0
	}
	if *bodyFlag != "" {
		if matched == 0 {
			fmt.Fprintf(os.Stderr, "httpmon query: no exchange #%d\n", q.id)
			return 1
		}
		if bad > 0 {
			return 1
		}
		return 0
	}
	if *format == "har" {
		if err := harOut.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "httpmon query: %v\n", err)
			return 1
		}
		return 0
	}
	if *live {
		writeLive(pos[0], *format == "json")
	}
	if *format == "summary" && !*follow && !*wait && matched != 1 {
		emitText(sanitizeLines(digest.String()) + "\n")
	}
	if matched == 0 && q.id != 0 {
		fmt.Fprintf(os.Stderr, "httpmon query: no exchange #%d\n", q.id)
		return 1
	}
	return 0
}

// readRecords calls fn for each exchange in r until fn returns false. With
// follow it waits at the end for more to be appended, until stop fires.
// Lines that are not exchanges are reported and skipped.
func readRecords(r io.Reader, follow bool, stop <-chan os.Signal, fn func(*exchange.Exchange) bool) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var pending []byte
	lineNo := 0
	for {
		chunk, err := br.ReadBytes('\n')
		pending = append(pending, chunk...)
		if errors.Is(err, io.EOF) {
			if !follow {
				if len(bytes.TrimSpace(pending)) == 0 {
					return nil
				}
				// A last line without a newline is still a line.
			} else {
				select {
				case <-stop:
					return nil
				case <-time.After(200 * time.Millisecond):
				}
				continue // keep the partial line until its newline arrives
			}
		} else if err != nil {
			return err
		}
		line := bytes.TrimSpace(pending)
		pending = nil
		lineNo++
		if len(line) == 0 {
			continue
		}
		var e exchange.Exchange
		if err := json.Unmarshal(line, &e); err != nil {
			fmt.Fprintf(os.Stderr, "httpmon query: line %d: not an exchange record: %v\n", lineNo, err)
			continue
		}
		if !exchange.SupportedVersion(e.V) {
			return fmt.Errorf("line %d: record version %d; this httpmon reads version 3 and %d records", lineNo, e.V, exchange.Version)
		}
		if !fn(&e) {
			return nil
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

// curlForExchange is a curl command that sends e's request again.
func curlForExchange(e *exchange.Exchange) string {
	maskForExport(e)
	var data []byte
	whole := true
	if b := e.Request.Body; b != nil {
		switch {
		case b.Raw != nil:
			data, _ = b.Raw.Bytes()
			whole = !b.Raw.Truncated
		case b.Text != nil:
			data, whole = []byte(*b.Text), !b.Truncated
		case b.Size > 0:
			data, whole = []byte{0}, false
		}
	}
	head := "# " + textsafe.Line(e.SummaryLine())
	return head + "\n" + curlFor(e.Method, e.URL, e.Request.Headers.HTTP(), data, whole)
}

// maskForExport masks credentials, unless --show-secrets, keeping raw bytes.
func maskForExport(e *exchange.Exchange) {
	e.URL = displayURL(e.URL)
	e.Request.Headers = exchange.FromHTTP(displayHeaders(e.Request.Headers.HTTP()))
	if e.Response != nil {
		e.Response.Headers = exchange.FromHTTP(displayHeaders(e.Response.Headers.HTTP()))
		if len(e.Response.Trailers) > 0 {
			e.Response.Trailers = exchange.FromHTTP(displayHeaders(e.Response.Trailers.HTTP()))
		}
	}
}

// writeLive lists a running session's exchanges still in flight.
func writeLive(arg string, asJSON bool) {
	dir, err := session.ResolveDir(arg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "httpmon query: --live: %v\n", err)
		return
	}
	var m session.Meta
	_ = session.ReadJSON(dir, session.MetaFile, &m)
	var l session.Live
	if !m.RunningIn(dir) || session.ReadJSON(dir, session.LiveFile, &l) != nil {
		if !asJSON {
			emitText("── session not running; nothing in flight\n")
		}
		return
	}
	for _, p := range l.InFlight {
		p.URL = displayURL(p.URL)
		if asJSON {
			emitJSON(struct {
				Event string `json:"event"`
				exchange.Pending
			}{"in_flight", p})
			continue
		}
		emitText(textsafe.Line(p.SummaryLine()) + "\n")
	}
	if asJSON {
		return
	}
	emitText(fmt.Sprintf("── running; %d in flight (as of %s)\n", len(l.InFlight), l.Updated.Format("15:04:05")))
}

// prepareForDisplay masks credentials, re-renders bodies from their raw bytes
// within the display budget, and drops the raw bytes, which are for replay.
func prepareForDisplay(e *exchange.Exchange) {
	prepareForDisplayWith(e, displayMaxBody, showSecrets)
}

func prepareForDisplayWith(e *exchange.Exchange, budget int, unmasked bool) {
	e.Request.Body, _ = rerenderWith(e.Request.Headers, e.Request.Body, budget)
	exchange.CompleteMeta(e, e.Request.Body)
	maskHdr := func(h exchange.Headers) exchange.Headers {
		if unmasked {
			return h
		}
		return exchange.FromHTTP(textsafe.MaskHeaders(h.HTTP()))
	}
	if !unmasked {
		e.URL = textsafe.MaskURL(e.URL)
	}
	e.Request.Headers = maskHdr(e.Request.Headers)
	if e.Response != nil {
		var savedStream *body.StreamInfo
		rawCut := false
		if e.Response.Body != nil {
			savedStream = e.Response.Body.Stream
			rawCut = e.Response.Body.Raw != nil && e.Response.Body.Raw.Truncated
		}
		e.Response.Headers = maskHdr(e.Response.Headers)
		if len(e.Response.Trailers) > 0 {
			e.Response.Trailers = maskHdr(e.Response.Trailers)
		}
		var hint string
		e.Response.Body, hint = rerenderWith(e.Response.Headers, e.Response.Body, budget)
		switch {
		case savedStream != nil && rawCut && e.Response.Body != nil:
			// Only a prefix of the stream was kept, but the summary saved at
			// capture time was built from its head and tail: re-decoding the
			// prefix would lose the closing events -- an error frame, the
			// token usage, the end of the assembled text. Keep the saved one.
			e.Response.Body.Stream = savedStream.Budgeted(budget)
			e.Response.Body.Truncated = true
			if savedStream.Error != "" {
				hint = savedStream.Error
				e.Response.Body.SoftErrorKind, e.Response.Body.SoftErrorHint = savedStream.Format, savedStream.Error
			}
		case savedStream != nil && e.Response.Body != nil && e.Response.Body.Stream != nil && e.Response.Body.Stream.TTFTMs == 0:
			// Timings cannot be decoded again from the bytes.
			e.Response.Body.Stream.TTFTMs = savedStream.TTFTMs
			e.Response.Body.Stream.TokensPerSec = savedStream.TokensPerSec
		}
		if e.Status >= 400 {
			e.Hint = hint
		} else if e.Status >= 200 && e.Status < 300 && e.AppError == nil && e.Response.Body != nil && e.Response.Body.SoftErrorKind != "" {
			e.AppError = &exchange.Error{Kind: e.Response.Body.SoftErrorKind, Message: e.Response.Body.SoftErrorHint}
		}
	}
	if e.WebSocket != nil {
		for i := range e.WebSocket.Messages {
			m := &e.WebSocket.Messages[i]
			if m.Text != nil && len(*m.Text) > budget {
				s, cut := textsafe.ClipUTF8(*m.Text, budget)
				m.Text, m.Truncated = &s, cut
			}
		}
	}
}

func rerenderWith(h exchange.Headers, b *body.Rendered, budget int) (*body.Rendered, string) {
	if b == nil {
		return nil, ""
	}
	if b.Raw == nil {
		hint := ""
		if b.JSON != nil {
			hint = body.ErrorHint(b.JSON)
		}
		return b, hint
	}
	raw, err := b.Raw.Bytes()
	if err != nil {
		b.Raw = nil
		return b, ""
	}
	r, hint := body.Render(h.HTTP(), raw, b.Raw.Truncated, b.Size, budget)
	if r != nil {
		r.Flow = b.Flow
	}
	return r, hint
}

// writeBody prints one body, decoded from its Content-Encoding, in full. On a
// terminal it is made safe to display; into a pipe or file the bytes go as
// they are, so they can be processed.
func writeBody(w io.Writer, e *exchange.Exchange, which string) int {
	var b *body.Rendered
	switch {
	case which == "request":
		b = e.Request.Body
	case e.Response != nil:
		b = e.Response.Body
	}
	if b == nil {
		fmt.Fprintf(os.Stderr, "httpmon query: exchange #%d has no %s body\n", e.ID, which)
		return 1
	}
	var data []byte
	truncated := false
	switch {
	case b.Raw != nil:
		raw, err := b.Raw.Bytes()
		if err != nil {
			fmt.Fprintf(os.Stderr, "httpmon query: %v\n", err)
			return 1
		}
		data, truncated = decodeContent(b.ContentEncoding, raw, b.Raw.Truncated)
	case b.Text != nil:
		data, truncated = []byte(*b.Text), b.Truncated
	case b.JSON != nil:
		data, _ = json.Marshal(b.JSON)
		truncated = b.Truncated
	default:
		fmt.Fprintf(os.Stderr, "httpmon query: exchange #%d's %s body was not kept (sessions keep bodies; --format json output does not)\n", e.ID, which)
		return 1
	}
	if isTerminal(w) {
		data = []byte(textsafe.Terminal(string(data)))
	}
	w.Write(data) //nolint:errcheck
	if truncated {
		fmt.Fprintf(os.Stderr, "httpmon query: only the first %d bytes of this body were recorded\n", len(data))
	}
	return 0
}

// renderExchangeText renders one exchange in the text style, for reading.
func renderExchangeText(e *exchange.Exchange) string {
	var b strings.Builder
	proto := ""
	if e.Request.Proto != "" {
		proto = " " + textsafe.Line(e.Request.Proto)
	}
	fmt.Fprintf(&b, "\n%s\n", paint(colCyan, fmt.Sprintf("=== #%d %s %s%s ===", e.ID, textsafe.Line(e.Method), textsafe.Line(e.URL), proto)))
	fmt.Fprintf(&b, "Time: %s  Duration: %.1fms\n", e.Time, e.DurationMs)
	if xray := formatExchangeXRay(e); xray != "" {
		b.WriteString(xray)
	}
	for _, i := range e.Informational {
		fmt.Fprintf(&b, "Interim response: %d %s after %.1fms\n", i.Status, http.StatusText(i.Status), i.AtMs)
		writeHeaderBlock(&b, i.Headers)
	}
	if e.Kind != "tunnel" && e.Kind != "connect" || len(e.Request.Headers) > 0 {
		b.WriteString("\nRequest headers:\n")
		writeHeaderBlock(&b, e.Request.Headers)
	}
	writeRenderedBody(&b, "Request body", e.Request.Body)
	switch {
	case e.Tunnel != nil && e.Tunnel.Unused:
		b.WriteString("\nThe client closed the connection after its TLS handshake without sending a request.\n" +
			"It may have connected ahead of need, or rejected httpmon's certificate once it had it.\n")
	case e.Kind == "tunnel" && e.Tunnel != nil:
		fmt.Fprintf(&b, "\n%s\n", paint(colYellow, fmt.Sprintf("Tunnel relayed: %d B↑  %d B↓", e.Tunnel.BytesUp, e.Tunnel.BytesDown)))
	case e.Error != nil:
		fmt.Fprintf(&b, "\n%s\n", paint(colRed, fmt.Sprintf("FAILED: %s", e.Error.Kind)))
		b.WriteString(textsafe.Terminal(e.Error.Message) + "\n")
	case e.Response != nil:
		fmt.Fprintf(&b, "\n%s\n", paint(colGreen, fmt.Sprintf("Response: %d %s %s", e.Status, textsafe.Line(e.StatusText), e.Response.Proto)))
		if e.AppError != nil {
			fmt.Fprintf(&b, "%s\n", paint(colRed, fmt.Sprintf("Protocol error (%s): %s", textsafe.Line(e.AppError.Kind), textsafe.Line(e.AppError.Message))))
		}
		writeHeaderBlock(&b, e.Response.Headers)
		writeRenderedBody(&b, "Response body", e.Response.Body)
		if len(e.Response.Trailers) > 0 {
			b.WriteString("\nTrailers:\n")
			writeHeaderBlock(&b, e.Response.Trailers)
		}
		if e.GRPC != nil {
			fmt.Fprintf(&b, "\ngRPC status: %d %s %s\n", e.GRPC.Code, e.GRPC.Name, textsafe.Line(e.GRPC.Message))
		}
	}
	if e.WebSocket != nil {
		fmt.Fprintf(&b, "\nWebSocket messages: %d\n", len(e.WebSocket.Messages)+e.WebSocket.Dropped)
		for _, m := range e.WebSocket.Messages {
			fmt.Fprintf(&b, "%s %s %s (%d bytes)\n", m.Time, m.From, m.Type, m.Size)
			switch {
			case m.Text != nil:
				b.WriteString(quoteBody(*m.Text) + "\n")
			case m.CloseCode != 0:
				b.WriteString(quoteBody(fmt.Sprintf("%d %s", m.CloseCode, m.CloseReason)) + "\n")
			}
		}
	}
	return b.String()
}

// formatExchangeXRay formats timing, connection/TLS, semantic and causal facts.
func formatExchangeXRay(e *exchange.Exchange) string {
	var b strings.Builder
	if t := e.Timings; t != nil {
		var parts []string
		if t.DNSMs > 0 {
			parts = append(parts, fmt.Sprintf("dns %.1fms", t.DNSMs))
		}
		if t.TCPMs > 0 {
			parts = append(parts, fmt.Sprintf("tcp %.1fms", t.TCPMs))
		}
		if t.TLSMs > 0 {
			parts = append(parts, fmt.Sprintf("tls %.1fms", t.TLSMs))
		}
		if t.SendMs > 0 {
			parts = append(parts, fmt.Sprintf("send %.1fms", t.SendMs))
		}
		if t.WaitMs > 0 || e.Error == nil {
			parts = append(parts, fmt.Sprintf("ttfb %.1fms", t.WaitMs))
		}
		if t.RecvMs > 0 {
			parts = append(parts, fmt.Sprintf("recv %.1fms", t.RecvMs))
		}
		line := strings.Join(parts, " · ")
		if e.Error != nil && e.Error.Phase != "" {
			// A failed exchange's last phase ran until the failure.
			line += " → failed during " + e.Error.Phase
		}
		fmt.Fprintf(&b, "Timing: %s\n", line)
	}
	if c := e.Conn; c != nil {
		certDesc := ""
		if c.CertSubject != "" || c.CertIssuer != "" {
			certDesc = "cert " + textsafe.Line(c.CertSubject)
			if c.CertIssuer != "" {
				certDesc += " by " + textsafe.Line(c.CertIssuer)
			}
			if c.CertDaysLeft != nil {
				certDesc += fmt.Sprintf(" (%dd left)", *c.CertDaysLeft)
			}
		}
		if c.ID > 0 || c.RemoteAddr != "" || c.TLSVersion != "" {
			reuse := "new"
			if c.Reused {
				reuse = "reused"
			}
			head := reuse
			if c.ID > 0 {
				head = fmt.Sprintf("#%d (%s)", c.ID, reuse)
			}
			if c.RemoteAddr != "" {
				head += " → " + textsafe.Line(c.RemoteAddr)
			}
			parts := []string{head}
			if c.TLSVersion != "" {
				tlsDesc := textsafe.Line(c.TLSVersion)
				if c.ALPN != "" {
					tlsDesc += " (" + textsafe.Line(c.ALPN) + ")"
				}
				if c.TLSResumed {
					tlsDesc += " resumed"
				}
				parts = append(parts, tlsDesc)
			}
			if certDesc != "" {
				parts = append(parts, certDesc)
			}
			fmt.Fprintf(&b, "Connection: %s\n", strings.Join(parts, " · "))
		} else if certDesc != "" {
			// A failed exchange keeps only what the server presented.
			fmt.Fprintf(&b, "Certificate presented: %s\n", certDesc)
		}
		if c.IdleMs > 0 {
			fmt.Fprintf(&b, "  Idle before reuse: %.1fms\n", c.IdleMs)
		}
		for _, a := range c.Attempts {
			outcome := "connected"
			if a.Error != "" {
				outcome = textsafe.Line(a.Error)
			}
			fmt.Fprintf(&b, "  Dial %s: %s after %.1fms (started at +%.1fms)\n", textsafe.Line(a.Addr), outcome, a.Ms, a.StartMs)
		}
		if len(c.DNSAddrs) > 0 {
			addrs := make([]string, len(c.DNSAddrs))
			for i, a := range c.DNSAddrs {
				addrs[i] = textsafe.Line(a)
			}
			fmt.Fprintf(&b, "  DNS: %s\n", strings.Join(addrs, ", "))
		}
		if len(c.CertSANs) > 0 {
			sans := make([]string, len(c.CertSANs))
			for i, n := range c.CertSANs {
				sans[i] = textsafe.Line(n)
			}
			fmt.Fprintf(&b, "  SANs: %s\n", strings.Join(sans, ", "))
		}
		if c.CertNotBefore != "" || c.CertNotAfter != "" {
			fmt.Fprintf(&b, "  Valid: %s → %s\n", textsafe.Line(c.CertNotBefore), textsafe.Line(c.CertNotAfter))
		}
		// The chain as presented, each certificate followed by its issuer.
		// An issuer the server did not send is marked: normal for the root,
		// a missing intermediate otherwise.
		switch {
		case len(c.CertChain) > 1:
			// Presented certificates are not assumed to issue one another:
			// each one's issuer is compared with the next presented subject,
			// so an intermediate left out between them shows as a gap.
			var links []string
			for i, r := range c.CertChain {
				links = append(links, textsafe.Line(r.Subject))
				if r.Issuer == "" || r.Issuer == r.Subject {
					continue // self-signed: nothing above it
				}
				if i+1 < len(c.CertChain) && c.CertChain[i+1].Subject == r.Issuer {
					continue // its issuer is the next certificate sent
				}
				links = append(links, textsafe.Line(r.Issuer)+" (not sent)")
			}
			fmt.Fprintf(&b, "  Chain: %s\n", strings.Join(links, " → "))
		case c.CertNotBefore != "" && c.CertIssuer != "" && c.CertIssuer != c.CertSubject:
			// Recorded by a version that keeps the chain, and only the leaf
			// was sent.
			fmt.Fprintf(&b, "  Chain: %s → %s (not sent)\n", textsafe.Line(c.CertSubject), textsafe.Line(c.CertIssuer))
		}
	}
	if c := e.Client; c != nil {
		line := fmt.Sprintf("Client: connection #%d", c.ConnID)
		if c.Addr != "" {
			line += " from " + textsafe.Line(c.Addr)
		}
		if c.TLSName != "" {
			line += ", asked for " + textsafe.Line(c.TLSName)
		}
		b.WriteString(line + "\n")
	}
	b.WriteString(flowLine("Request", e.Request.Body))
	if e.Response != nil {
		b.WriteString(flowLine("Response", e.Response.Body))
	}
	for _, cut := range []struct {
		what string
		c    *exchange.BodyCut
	}{{"Request", e.Request.Cut}, {"Response", responseCut(e)}} {
		if cut.c == nil {
			continue
		}
		line := cut.c.Describe(cut.what + " body")
		if cut.c.Message != "" {
			line += ": " + textsafe.Line(cut.c.Message)
		}
		fmt.Fprintf(&b, "%s\n", line)
	}
	if cs := e.Cause; cs != nil {
		var parts []string
		if cs.RedirectFrom > 0 {
			s := fmt.Sprintf("followed redirect from #%d", cs.RedirectFrom)
			if cs.AuthStripped {
				s += " (Authorization header dropped)"
			}
			parts = append(parts, s)
		}
		if cs.Attempt >= 2 {
			parts = append(parts, fmt.Sprintf("retry #%d of #%d", cs.Attempt, cs.RetryOf))
		}
		if len(parts) > 0 {
			fmt.Fprintf(&b, "Cause: %s\n", strings.Join(parts, "; "))
		}
	}
	if m := e.Meta; m != nil {
		if t := m.Trace; t != nil {
			var parts []string
			for _, p := range [][2]string{{"trace", t.TraceID}, {"span", t.SpanID}, {"request", t.RequestID}} {
				if p[1] != "" {
					parts = append(parts, p[0]+"="+textsafe.Line(p[1]))
				}
			}
			fmt.Fprintf(&b, "Trace: %s\n", strings.Join(parts, " "))
		}
		if m.RPCMethod != "" {
			fmt.Fprintf(&b, "JSON-RPC: %s\n", textsafe.Line(m.RPCMethod))
		}
		if m.GraphQLOp != "" {
			fmt.Fprintf(&b, "GraphQL: %s\n", textsafe.Line(m.GraphQLOp))
		}
		if a := m.Auth; a != nil {
			var parts []string
			parts = append(parts, textsafe.Line(a.Scheme))
			if a.Alg != "" {
				parts = append(parts, "alg="+textsafe.Line(a.Alg))
			}
			if a.Subject != "" {
				parts = append(parts, "sub="+textsafe.Line(a.Subject))
			}
			if a.Issuer != "" {
				parts = append(parts, "iss="+textsafe.Line(a.Issuer))
			}
			if a.ExpiresAt != "" {
				exp := "exp=" + a.ExpiresAt
				if a.Expired {
					exp += " [EXPIRED]"
				}
				parts = append(parts, exp)
			}
			if a.Region != "" {
				parts = append(parts, "region="+textsafe.Line(a.Region))
			}
			if a.Service != "" {
				parts = append(parts, "service="+textsafe.Line(a.Service))
			}
			fmt.Fprintf(&b, "Auth: %s\n", strings.Join(parts, " "))
		}
		if rl := m.RateLimit; rl != nil {
			var parts []string
			if rl.Remaining != "" || rl.Limit != "" {
				parts = append(parts, fmt.Sprintf("remaining=%s/%s", textsafe.Line(rl.Remaining), textsafe.Line(rl.Limit)))
			}
			if rl.RetryAfter != "" {
				parts = append(parts, "retry-after="+textsafe.Line(rl.RetryAfter))
			}
			if rl.Reset != "" {
				parts = append(parts, "reset="+textsafe.Line(rl.Reset))
			}
			fmt.Fprintf(&b, "Rate-Limit: %s\n", strings.Join(parts, " "))
		}
		if len(m.ServerTiming) > 0 {
			parts := make([]string, len(m.ServerTiming))
			for i, st := range m.ServerTiming {
				p := textsafe.Line(st.Name)
				if st.DurMs != nil {
					p += fmt.Sprintf(" %.1fms", *st.DurMs)
				}
				if st.Desc != "" {
					p += " (" + textsafe.Line(st.Desc) + ")"
				}
				parts[i] = p
			}
			fmt.Fprintf(&b, "Server timing: %s\n", strings.Join(parts, " · "))
		}
		if m.Cache != "" {
			fmt.Fprintf(&b, "Cache: %s\n", textsafe.Line(m.Cache))
		}
		if p := m.CachePolicy; p != nil {
			fmt.Fprintf(&b, "Cache policy: %s\n", textsafe.Line(p.Verdict))
		}
		for _, c := range m.Cookies {
			if c.Problem != "" {
				fmt.Fprintf(&b, "Cookie %s [PROBLEM: %s]\n", textsafe.Line(c.Name), textsafe.Line(c.Problem))
			}
		}
		if c := m.CORS; c != nil {
			line := "origin=" + textsafe.Line(c.Origin)
			if c.AllowOrigin != "" {
				line += " allow=" + textsafe.Line(c.AllowOrigin)
			}
			if c.Problem != "" {
				line += " [PROBLEM: " + textsafe.Line(c.Problem) + "]"
			}
			fmt.Fprintf(&b, "CORS: %s\n", line)
		}
	}
	return b.String()
}

// flowLine describes a transfer slow enough to be described.
func flowLine(what string, b *body.Rendered) string {
	if b == nil || b.Flow == nil {
		return ""
	}
	f := b.Flow
	line := fmt.Sprintf("%s body: %s/s", what, humanBytes(int64(f.BytesPerSec)))
	if f.MaxGapMs > 0 {
		line += fmt.Sprintf(", longest pause %.1fms after %s", f.MaxGapMs, humanBytes(f.GapAt))
		if f.GapEvent > 0 {
			line += fmt.Sprintf(" (event %d)", f.GapEvent)
		}
		line += ", waiting for the " + f.GapBy
	}
	return line + "\n"
}

func writeRenderedBody(b *strings.Builder, title string, r *body.Rendered) {
	if r == nil {
		return
	}
	var s string
	switch {
	case r.Stream != nil:
		s = body.FormatStreamText(r.Stream)
	case len(r.Parts) > 0:
		s = body.FormatPartsText(r.Parts)
	case r.JSON != nil:
		j, _ := json.MarshalIndent(r.JSON, "", "  ")
		s = string(j)
	case r.Text != nil:
		s = *r.Text
	case len(r.GRPC) > 0:
		j, _ := json.MarshalIndent(r.GRPC, "", "  ")
		s = string(j)
	default:
		s = fmt.Sprintf("[binary, %d bytes]", r.Size)
	}
	if r.Truncated && r.Stream == nil {
		s += truncationMarker
	}
	if r.LLM != nil {
		s = body.FormatLLMText(r.LLM) + "\n" + s
	}
	if r.DecodedSize > 0 {
		title += fmt.Sprintf(" (%s, %d B → %d B)", textsafe.Line(r.ContentEncoding), r.Size, r.DecodedSize)
	}
	fmt.Fprintf(b, "\n%s:\n%s\n", title, quoteBody(s))
}

// exitWaitTimeout is query --wait's exit code when nothing matched in time.
const exitWaitTimeout = 4

// openStore opens what a user named: a session name or directory, or an
// exchanges file. An index it has to rebuild is saved unless the session is
// running, since then its own process writes the index.
func openStore(arg string) (*store.Store, error) { return openStoreOnly(arg, nil) }

// openStoreOnly is openStore keeping only the entries want accepts.
func openStoreOnly(arg string, want func(int) bool) (*store.Store, error) {
	path, err := session.Resolve(arg)
	if err != nil {
		return nil, err
	}
	persist := false
	if filepath.Base(path) == session.ExchangesFile {
		var m session.Meta
		dir := filepath.Dir(path)
		persist = session.ReadJSON(dir, session.MetaFile, &m) != nil || !m.RunningIn(dir)
	}
	return store.OpenOnly(path, persist, want)
}

// eachMatching visits a store's exchanges that pass q, filtering on the
// index first. With summaryOnly, exchanges that pass are given to line as
// their indexed summary and never read; otherwise each is read and given to
// full, until it returns false.
func eachMatching(st *store.Store, q *queryFilter, summaryOnly bool, line func(string, *exchange.Exchange), full func(*exchange.Exchange) bool) error {
	indexed := *q
	indexed.grep, indexed.trace = nil, ""
	if q.status.MatchCut() || q.status.MatchIncomplete() {
		indexed.status = nil
	}
	for _, en := range st.Entries {
		light := en.Light()
		if !indexed.match(light) {
			continue
		}
		if summaryOnly {
			line(en.Summary, light)
			continue
		}
		e, err := st.Read(en)
		if err != nil {
			return err
		}
		if !full(e) {
			return nil
		}
	}
	return nil
}

// waitFor gives fn the exchanges that pass q -- those already recorded
// after q.after, then new ones as they are added -- until fn returns false.
// It reports whether the timeout passed first.
func waitFor(st *store.Store, q *queryFilter, timeout time.Duration, stop <-chan os.Signal, fn func(*exchange.Exchange) bool) (bool, error) {
	done := false
	if err := eachMatching(st, q, false, nil, func(e *exchange.Exchange) bool {
		if q.match(e) && !fn(e) {
			done = true
			return false
		}
		return true
	}); err != nil || done {
		return false, err
	}
	path, end := st.Tail()
	if path == "" {
		return true, nil
	}
	return followFrom(st.Dir, path, end, stop, time.After(timeout), func() {
		q.after = 0 // ids start over with the session
	}, fn)
}

// followFrom reads exchanges appended to path from offset on, until fn
// returns false, stop fires or deadline passes (reported as true). A
// session's current segment is replaced when the session is rotated or
// started again; either way it moves on to the new file, and says so (and
// calls restarted, if set) when the session started again.
func followFrom(dir, path string, offset int64, stop <-chan os.Signal, deadline <-chan time.Time, restarted func(), fn func(*exchange.Exchange) bool) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer func() { f.Close() }() //nolint:errcheck
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return false, err
	}
	br := bufio.NewReaderSize(f, 64*1024)
	var pending []byte
	pos := offset
	for {
		chunk, err := br.ReadBytes('\n')
		pending = append(pending, chunk...)
		if err != nil && !errors.Is(err, io.EOF) {
			return false, err
		}
		if errors.Is(err, io.EOF) {
			// At the end: has the file been replaced or cut short?
			if dir != "" && len(pending) == 0 {
				cur, serr := os.Stat(path)
				old, ferr := f.Stat()
				if serr == nil && ferr == nil && (!os.SameFile(cur, old) || cur.Size() < pos) {
					if os.SameFile(cur, old) || !store.IsSegmentOf(dir, old) {
						fmt.Fprintln(os.Stderr, "── session started again")
						if restarted != nil {
							restarted()
						}
					} else {
						// Rotated, perhaps more than once since the last
						// look: read the segments written in between.
						for _, seg := range store.SegmentsAfter(dir, old) {
							if done, err := readWhole(seg, fn); err != nil || done {
								return false, err
							}
						}
					}
					nf, err := os.Open(path)
					if err != nil {
						return false, err
					}
					f.Close() //nolint:errcheck
					f, pos = nf, 0
					br.Reset(f)
					continue
				}
			}
			select {
			case <-stop:
				return false, nil
			case <-deadline:
				return true, nil
			case <-time.After(200 * time.Millisecond):
			}
			continue // keep a partial line until its newline arrives
		}
		pos += int64(len(pending))
		line := bytes.TrimSpace(pending)
		pending = nil
		if len(line) == 0 {
			continue
		}
		var e exchange.Exchange
		if json.Unmarshal(line, &e) != nil || !exchange.SupportedVersion(e.V) {
			continue
		}
		if !fn(&e) {
			return false, nil
		}
	}
}

// sessionFiles lists what to read for a session, oldest segment first: all
// its segments, or the one file named.
func sessionFiles(arg string) ([]string, error) {
	path, err := session.Resolve(arg)
	if err != nil || filepath.Base(path) != session.ExchangesFile {
		return []string{path}, err
	}
	return store.Segments(filepath.Dir(path))
}

// readWhole gives fn each exchange in a file, reporting whether fn stopped.
func readWhole(path string, fn func(*exchange.Exchange) bool) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, nil // removed meanwhile: nothing to read
	}
	defer f.Close()
	rd := exchange.NewReader(f)
	for {
		e, err := rd.Next()
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			if strings.HasPrefix(err.Error(), "line ") {
				continue // one bad line
			}
			return false, err
		}
		if !fn(e) {
			return true, nil
		}
	}
}

func responseCut(e *exchange.Exchange) *exchange.BodyCut {
	if e.Response == nil {
		return nil
	}
	return e.Response.Cut
}
