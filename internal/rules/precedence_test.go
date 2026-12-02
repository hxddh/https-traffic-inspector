package rules

import "testing"

// D13: run.go builds each of the mock/fault/map lists with the CLI rules
// first, and Decide takes the first matching rule, so a CLI rule overrides a
// config rule for the same pattern. This locks that first-match ordering.
func TestDecide_FirstMatchWins_CLIOverridesConfig(t *testing.T) {
	// Order as run.go now builds it: CLI first, then config.
	s, err := NewSet(
		[]string{"api.example.com/v1 => 201 cli", "api.example.com/v1 => 500 config"},
		[]string{"api.example.com/f => reset", "api.example.com/f => delay 3s"},
		[]string{"api.example.com => 10.0.0.1:1", "api.example.com => 10.0.0.2:2"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if d := s.Decide("GET", "api.example.com", "/v1"); d.Mock == nil || d.Mock.Status != 201 {
		t.Errorf("mock: CLI rule (201) should win, got %+v", d.Mock)
	}
	if d := s.Decide("GET", "api.example.com", "/f"); d.Fault == nil || d.Fault.Source != "api.example.com/f => reset" {
		t.Errorf("fault: CLI rule (reset) should win, got %+v", d.Fault)
	}
	if d := s.Decide("GET", "api.example.com", "/"); d.Map == nil || d.Map.To.Host != "10.0.0.1:1" {
		t.Errorf("map: CLI rule should win, got %+v", d.Map)
	}
}
