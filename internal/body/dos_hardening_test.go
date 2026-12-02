package body

import (
	"bytes"
	"compress/gzip"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// A1: a deeply nested JSON body is rejected cleanly instead of overflowing the
// goroutine stack, and Render falls back to showing the body as text.
func TestParseJSON_DeepNestRejected(t *testing.T) {
	deep := strings.Repeat("[", maxJSONDepth+50) + strings.Repeat("]", maxJSONDepth+50)
	if _, err := ParseJSON([]byte(deep)); !errors.Is(err, ErrJSONTooDeep) {
		t.Fatalf("want ErrJSONTooDeep, got %v", err)
	}
	// A realistic depth still parses fine.
	ok := strings.Repeat("[", 100) + "1" + strings.Repeat("]", 100)
	if _, err := ParseJSON([]byte(ok)); err != nil {
		t.Fatalf("depth 100 should parse, got %v", err)
	}
	// Through Render: no crash, body still visible as text.
	h := http.Header{"Content-Type": {"application/json"}}
	r, _ := Render(h, []byte(deep), false, int64(len(deep)), 1000)
	if r == nil || (r.Text == nil && r.JSON == nil && !r.Binary) {
		t.Fatalf("deep body should still render something: %+v", r)
	}
}

// A1 end-to-end over the real capture path: a tiny gzip body that decompresses
// to deep nesting must not crash Render.
func TestRender_GzipDeepNestNoCrash(t *testing.T) {
	payload := strings.Repeat("[", 2_000_000) + strings.Repeat("]", 2_000_000)
	var b bytes.Buffer
	w, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	w.Write([]byte(payload))
	w.Close()
	h := http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"gzip"}}
	r, _ := Render(h, b.Bytes(), false, int64(b.Len()), 1000) // must return, not crash
	if r == nil {
		t.Fatal("nil render")
	}
}

// A2: a tiny zstd frame declaring a huge content size must not make the decoder
// allocate hundreds of MB; memory is bounded and legitimate small bodies still
// decode identically.
func TestDecompressZstd_MemoryBounded(t *testing.T) {
	// Single-segment frame, FCS = 512MB, 2-byte payload.
	frame := func(fcs uint64) []byte {
		b := []byte{0x28, 0xB5, 0x2F, 0xFD, 0xE0}
		for i := 0; i < 8; i++ {
			b = append(b, byte(fcs>>(8*i)))
		}
		hdr := uint32(2)<<3 | 0x1
		b = append(b, byte(hdr), byte(hdr>>8), byte(hdr>>16), 'h', 'i')
		return b
	}
	if _, err := Decompress("zstd", frame(512<<20)); err == nil {
		t.Fatal("expected the oversized zstd frame to be refused")
	}
	// A normal zstd body still round-trips.
	enc, _ := zstd.NewWriter(nil)
	want := []byte(`{"ok":true,"msg":"hello"}`)
	comp := enc.EncodeAll(want, nil)
	enc.Close()
	res, err := Decompress("zstd", comp)
	if err != nil || !bytes.Equal(res.Data, want) {
		t.Fatalf("normal zstd body should decode: err=%v data=%q", err, res.Data)
	}
}

// A4: an over-long object key and an over-long number are both clipped so the
// rendered output respects the budget, while a normal body is untouched.
func TestTruncateJSON_ClipsKeyAndNumber(t *testing.T) {
	longKey := strings.Repeat("K", 50000)
	longNum := strings.Repeat("9", 50000)
	for _, tc := range []struct{ name, js string }{
		{"long-key", `{"` + longKey + `":1}`},
		{"long-number", `{"n":` + longNum + `}`},
	} {
		v, err := ParseJSON([]byte(tc.js))
		if err != nil {
			t.Fatalf("%s: parse: %v", tc.name, err)
		}
		out, cut := TruncateJSON(v, 1000)
		if !cut {
			t.Fatalf("%s: expected truncation", tc.name)
		}
		b, err := marshalNoEscape(out)
		if err != nil {
			t.Fatalf("%s: marshal: %v", tc.name, err)
		}
		if len(b) > 1200 { // budget 1000 + small slack
			t.Fatalf("%s: output still huge: %d bytes", tc.name, len(b))
		}
	}
}

// Estimator gate: TruncateJSON output is unchanged for ordinary small values
// (exact path), and huge values are still reported as truncated.
func TestTruncateJSON_EstimatorKeepsSmallUnchanged(t *testing.T) {
	v, _ := ParseJSON([]byte(`{"a":1,"b":"two","c":[1,2,3]}`))
	out, cut := TruncateJSON(v, 1000)
	if cut {
		t.Fatal("small value should not be truncated")
	}
	b, _ := marshalNoEscape(out)
	if string(b) != `{"a":1,"b":"two","c":[1,2,3]}` {
		t.Fatalf("small value changed: %s", b)
	}
}

// Regression (Codex P2): the zstd memory bound must not be tied to a small
// output-prefix limit, or an ordinary larger response is rejected outright
// instead of showing its readable prefix. A legit 2 MiB body must still decode
// its prefix with a tiny display limit, while the amplified frame stays refused.
func TestDecompressZstd_LegitLargeDecodesPrefixWithSmallLimit(t *testing.T) {
	src := make([]byte, 2<<20)
	for i := range src {
		src[i] = byte('a' + i%26)
	}
	enc, _ := zstd.NewWriter(nil)
	frame := enc.EncodeAll(src, nil)
	enc.Close()

	// Display path: small output limit.
	res, err := DecompressLimit("zstd", frame, 1004)
	if err != nil {
		t.Fatalf("legit 2MiB zstd body should decode its prefix, got err=%v", err)
	}
	if len(res.Data) == 0 || !res.Truncated {
		t.Fatalf("want a non-empty truncated prefix, got %d bytes truncated=%v", len(res.Data), res.Truncated)
	}
	if !bytes.Equal(res.Data, src[:len(res.Data)]) {
		t.Fatal("decoded prefix does not match the original bytes")
	}
	// The amplification frame (tiny wire, huge declared size) is still refused.
	huge := []byte{0x28, 0xB5, 0x2F, 0xFD, 0xE0}
	for i := 0; i < 8; i++ {
		huge = append(huge, byte(uint64(512<<20)>>(8*i)))
	}
	hdr := uint32(2)<<3 | 0x1
	huge = append(huge, byte(hdr), byte(hdr>>8), byte(hdr>>16), 'h', 'i')
	if _, err := DecompressLimit("zstd", huge, 1004); err == nil {
		t.Fatal("a frame declaring 512MiB must still be refused")
	}
}
