package textsafe

import (
	"net/http"
	"strings"
	"testing"
)

// C12: additional credential headers are masked; URL-valued headers have only
// their sensitive parts masked; token-as-username userinfo is masked.
func TestMaskHeaders_ExtraCredentialsAndURLValued(t *testing.T) {
	in := http.Header{
		"X-Auth-Key":      {"AKSECRET1234567890"},
		"X-Client-Secret": {"CSSECRET1234567890"},
		"Referer":         {"https://a/cb?access_token=REFSECRET1234567890&page=2"},
		"X-Request-Id":    {"keep-me-visible"},
	}
	out := MaskHeaders(in)
	if strings.Contains(out.Get("X-Auth-Key"), "AKSECRET1234567890") {
		t.Error("X-Auth-Key not masked")
	}
	if strings.Contains(out.Get("X-Client-Secret"), "CSSECRET1234567890") {
		t.Error("X-Client-Secret not masked")
	}
	ref := out.Get("Referer")
	if strings.Contains(ref, "REFSECRET1234567890") {
		t.Errorf("Referer token leaked: %q", ref)
	}
	if !strings.Contains(ref, "page=2") {
		t.Errorf("Referer over-masked, lost non-secret parts: %q", ref)
	}
	if out.Get("X-Request-Id") != "keep-me-visible" {
		t.Error("non-sensitive header should be untouched")
	}
}

func TestMaskURL_TokenAsUsername(t *testing.T) {
	got := MaskURL("https://ghp_TOKENSECRET1234567890@github.com/x")
	if strings.Contains(got, "ghp_TOKENSECRET1234567890") {
		t.Errorf("token-as-username leaked: %q", got)
	}
	if !strings.Contains(got, "github.com/x") {
		t.Errorf("host/path should remain: %q", got)
	}
}
