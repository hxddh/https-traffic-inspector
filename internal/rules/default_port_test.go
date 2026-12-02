package rules

import "testing"

// D15: a pattern that spells out the default port must match the default-port
// host (whose port is stripped before matching), instead of matching nothing.
func TestParseMatch_DefaultPortPattern(t *testing.T) {
	r, err := Parse(KindMock, "p443.test:443 => 418 x")
	if err != nil {
		t.Fatal(err)
	}
	if !r.matches("GET", "p443.test/", nil) {
		t.Error("host:443 pattern should match the default-port host")
	}
	if !r.matches("GET", "p443.test/a/b", nil) {
		t.Error("host:443 pattern should match any path on the default-port host")
	}
	// http default port too.
	r80, _ := Parse(KindMock, "p80.test:80/x => 418 y")
	if !r80.matches("GET", "p80.test/x", nil) {
		t.Error("host:80 pattern should match the default-port host")
	}
	// A non-default port is still matched literally, not stripped.
	r2, err := Parse(KindMock, "p.test:8443/x => 200 ok")
	if err != nil {
		t.Fatal(err)
	}
	if !r2.matches("GET", "p.test:8443/x", nil) {
		t.Error("explicit non-default port should still match")
	}
	if r2.matches("GET", "p.test/x", nil) {
		t.Error("non-default-port pattern must not match a port-less host")
	}
}

// Regression (Codex P2): a pattern spelling a default port must still match a
// request that keeps that port because it is non-default for its scheme
// (https on :80, http on :443), not only the port-stripped default host.
func TestParseMatch_DefaultPortCrossScheme(t *testing.T) {
	r80, err := Parse(KindMock, "h.test:80/x => 418 X")
	if err != nil {
		t.Fatal(err)
	}
	if !r80.matches("GET", "h.test/x", nil) {
		t.Error("h.test:80 should match the http-default (port-stripped) host")
	}
	if !r80.matches("GET", "h.test:80/x", nil) {
		t.Error("h.test:80 should still match an https:80 request (port kept in target)")
	}
	r443, err := Parse(KindMock, "h.test:443/x => 418 X")
	if err != nil {
		t.Fatal(err)
	}
	if !r443.matches("GET", "h.test/x", nil) {
		t.Error("h.test:443 should match the https-default (port-stripped) host")
	}
	if !r443.matches("GET", "h.test:443/x", nil) {
		t.Error("h.test:443 should still match an http:443 request (port kept in target)")
	}
	// A different host on the same default port must not bleed through.
	if r443.matches("GET", "other.test:443/x", nil) {
		t.Error("must not match a different host")
	}
}
