package tunnel

import (
	"encoding/json"
	"math"
	"testing"
)

func TestParseKCPMode(t *testing.T) {
	cases := []struct {
		in      string
		want    KCPMode
		wantErr bool
	}{
		{"", KCPModeAuto, false},
		{"auto", KCPModeAuto, false},
		{"ON", KCPModeAuto, false},
		{"true", KCPModeAuto, false},
		{"1", KCPModeAuto, false},
		{"yes", KCPModeAuto, false},
		{"force", KCPModeForce, false},
		{"always", KCPModeForce, false},
		{"ARQ", KCPModeForce, false},
		{"dup2", KCPModeDup2, false},
		{"aggressive", KCPModeDup2, false},
		{"lossy", KCPModeDup2, false},
		{"off", KCPModeOff, false},
		{"false", KCPModeOff, false},
		{"0", KCPModeOff, false},
		{"no", KCPModeOff, false},
		{"bogus", "", true},
	}
	for _, tc := range cases {
		got, err := ParseKCPMode(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseKCPMode(%q) = %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ParseKCPMode(%q) = (%q, %v), want %q", tc.in, got, err, tc.want)
		}
	}
}

func TestFormatKCPMetricsJSON(t *testing.T) {
	checkPayload := func(got string, wantVar, wantLoss float64) {
		t.Helper()
		var parsed struct {
			Operations []struct {
				Type  string `json:"type"`
				Value struct {
					DelayVariance float64 `json:"delayVariance"`
					LostRate      float64 `json:"lostRate"`
				} `json:"value"`
			} `json:"operations"`
		}
		if err := json.Unmarshal([]byte(got), &parsed); err != nil {
			t.Fatalf("invalid JSON %q: %v", got, err)
		}
		if len(parsed.Operations) != 1 || parsed.Operations[0].Type != "dup" {
			t.Fatalf("unexpected operations in %q: %+v", got, parsed.Operations)
		}
		if parsed.Operations[0].Value.DelayVariance != wantVar || parsed.Operations[0].Value.LostRate != wantLoss {
			t.Fatalf("got (%.2f, %.2f) from %q, want (%.2f, %.2f)",
				parsed.Operations[0].Value.DelayVariance, parsed.Operations[0].Value.LostRate, got, wantVar, wantLoss)
		}
	}

	checkPayload(FormatKCPMetricsJSON(12.345, 4.5), 12.35, 4.5)
	checkPayload(FormatKCPMetricsJSON(-5, -1), 0, 0)
	checkPayload(FormatKCPMetricsJSON(math.NaN(), 150), 0, 100)
	checkPayload(FormatKCPMetricsJSON(math.Inf(1), math.Inf(-1)), 0, 0)
}

func TestParseTCPMultipathMode(t *testing.T) {
	cases := []struct {
		in      string
		want    TCPMultipathMode
		wantErr bool
	}{
		{"", TCPMultipathKCP, false},
		{"auto", TCPMultipathKCP, false},
		{"kcp", TCPMultipathKCP, false},
		{"on", TCPMultipathKCP, false},
		{"true", TCPMultipathKCP, false},
		{"1", TCPMultipathKCP, false},
		{"yes", TCPMultipathKCP, false},
		{"dual", TCPMultipathDual, false},
		{"2+1", TCPMultipathDual, false},
		{"tcp2", TCPMultipathTCP2, false},
		{"TCP", TCPMultipathTCP2, false},
		{"off", TCPMultipathOff, false},
		{"false", TCPMultipathOff, false},
		{"0", TCPMultipathOff, false},
		{"no", TCPMultipathOff, false},
		{"bogus", "", true},
	}
	for _, tc := range cases {
		got, err := ParseTCPMultipathMode(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseTCPMultipathMode(%q) = %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ParseTCPMultipathMode(%q) = (%q, %v), want %q", tc.in, got, err, tc.want)
		}
	}
}

func TestEffectiveTCPMultipathClamping(t *testing.T) {
	// Explicit UDP sessions > 0 with TCP off enforces tcp_session_size >= 1.
	mode, tcpSz, udpSz := (KCPConfig{Mode: KCPModeOff, UDPSessions: 9}).EffectiveTCPMultipath()
	if mode != TCPMultipathOff || tcpSz != 1 || udpSz != MaxTCPMultipathLinks {
		t.Fatalf("got (%q, %d, %d), want (off, 1, %d)", mode, tcpSz, udpSz, MaxTCPMultipathLinks)
	}
}
