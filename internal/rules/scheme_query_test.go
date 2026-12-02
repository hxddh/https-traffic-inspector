package rules

import "testing"

// D14: a "://" inside a query value must not be mistaken for a scheme and
// retarget the rule to the host in the query.
func TestParseMatch_SchemeInQueryNotStripped(t *testing.T) {
	r, err := Parse(KindMock, "GET api.example.com/x?u=https://evil.com/ => 418 x")
	if err != nil {
		t.Fatal(err)
	}
	if !r.matches("GET", "api.example.com/x?u=https://evil.com/", nil) {
		t.Error("should match the real api.example.com request")
	}
	if r.matches("GET", "evil.com/totally/unrelated", nil) {
		t.Error("must not match evil.com taken from the query value")
	}
	// A genuine leading scheme is still stripped and matches.
	r2, err := Parse(KindMock, "https://api.example.com/v1 => 200 ok")
	if err != nil {
		t.Fatal(err)
	}
	if !r2.matches("GET", "api.example.com/v1", nil) {
		t.Error("leading scheme should still be stripped and match")
	}
}
