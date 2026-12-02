package main

import (
	"io"
	"testing"

	"github.com/hxddh/https-traffic-inspector/v5/internal/rules"
)

// D16: a response header rule must take effect on a mock response, not just be
// labelled as applied.
func TestMock_ResponseHeaderRuleApplies(t *testing.T) {
	rs, err := rules.NewSet(
		[]string{`GET h16.test/m => 200 ok`},
		nil, nil,
		"h16.test => response set X-Added: yes",
		"h16.test => response remove Server",
	)
	if err != nil {
		t.Fatal(err)
	}
	saved, savedRec := activeRules, recordedMocks
	activeRules, recordedMocks = rs, nil
	t.Cleanup(func() { activeRules, recordedMocks = saved, savedRec })

	c := proxyClient(t)
	resp, err := c.Get("http://h16.test/m")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body) //nolint:errcheck
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Added"); got != "yes" {
		t.Errorf("X-Added = %q, want \"yes\" (response header rule not applied to mock)", got)
	}
}
