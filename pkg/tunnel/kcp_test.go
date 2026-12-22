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

func TestBuildGameConfigWithKCPModes(t *testing.T) {
	serverRulers := []interface{}{
		map[string]interface{}{"delayVariance": 2.0, "lostRate": 3.0, "dup": 2},
	}
	custom := map[string]interface{}{
		"qyproxy_game_config": map[string]interface{}{
			"enableProxyModeDNS":   true,
			"log_level":            "DEBUG",
			"confuse":              9,
			"enableKcp":            true,
			"enableKcpTunnel":      true,
			"turnOnKcpTunnelForce": true,
			"tunnelCount":          float64(4),
			"kcpAliveDeadline":     float64(45),
			"kcpDupRulers": map[string]interface{}{
				"fixedDup": float64(2),
				"rulers":   serverRulers,
			},
		},
	}

	autoCfg := BuildGameConfigWithKCP(custom, KCPConfig{Mode: KCPModeAuto})
	if _, ok := autoCfg["enableKcpTunnel"]; ok {
		t.Fatalf("dead key enableKcpTunnel must be stripped, got %+v", autoCfg)
	}
	if autoCfg["enableKcp"] != true || autoCfg["enableKcpFully"] != true ||
		autoCfg["turnOnKcpTunnelForce"] != true || autoCfg["turnOffKcpTunnel"] != false {
		t.Fatalf("unexpected auto flags: %+v", autoCfg)
	}
	if autoCfg["tunnelCount"] != 4 || autoCfg["kcpAliveDeadline"] != 45 {
		t.Fatalf("expected server tunnelCount=4 and kcpAliveDeadline=45 preserved, got %v / %v", autoCfg["tunnelCount"], autoCfg["kcpAliveDeadline"])
	}
	rulersMap := autoCfg["kcpDupRulers"].(map[string]interface{})
	if rulersMap["fixedDup"] != 0 {
		t.Fatalf("expected fixedDup=0 in auto mode, got %v", rulersMap["fixedDup"])
	}
	gotRulers := rulersMap["rulers"].([]interface{})
	if len(gotRulers) != 1 {
		t.Fatalf("expected server rulers preserved in auto mode, got %+v", gotRulers)
	}

	// Verify explicit client TunnelCount/AliveDeadline override server values.
	overrideCfg := BuildGameConfigWithKCP(custom, KCPConfig{Mode: KCPModeAuto, TunnelCount: 5, AliveDeadline: 20})
	if overrideCfg["tunnelCount"] != 5 || overrideCfg["kcpAliveDeadline"] != 20 {
		t.Fatalf("expected client overrides tunnelCount=5 alive=20, got %v / %v", overrideCfg["tunnelCount"], overrideCfg["kcpAliveDeadline"])
	}

	// Verify KCPModeForce sets fixedDup=1.
	forceCfg := BuildGameConfigWithKCP(nil, KCPConfig{Mode: KCPModeForce})
	if forceCfg["tunnelCount"] != DefaultKCPTunnelCount || forceCfg["kcpAliveDeadline"] != DefaultKCPAliveDeadline {
		t.Fatalf("expected default tunnelCount=%d and deadline=%d, got %v / %v", DefaultKCPTunnelCount, DefaultKCPAliveDeadline, forceCfg["tunnelCount"], forceCfg["kcpAliveDeadline"])
	}
	forceRulers := forceCfg["kcpDupRulers"].(map[string]interface{})
	if forceRulers["fixedDup"] != 1 {
		t.Fatalf("expected fixedDup=1 for KCPModeForce, got %v", forceRulers["fixedDup"])
	}
	if _, hasRulers := forceRulers["rulers"]; hasRulers {
		t.Fatalf("expected no rulers array needed for fixedDup=1, got %+v", forceRulers)
	}

	// Verify KCPModeDup2 sets fixedDup=2.
	dup2Cfg := BuildGameConfigWithKCP(nil, KCPConfig{Mode: KCPModeDup2, TunnelCount: 99})
	if dup2Cfg["tunnelCount"] != MaxKCPTunnelCount {
		t.Fatalf("expected TunnelCount clamped to %d, got %v", MaxKCPTunnelCount, dup2Cfg["tunnelCount"])
	}
	dup2Rulers := dup2Cfg["kcpDupRulers"].(map[string]interface{})
	if dup2Rulers["fixedDup"] != 2 {
		t.Fatalf("expected fixedDup=2 for KCPModeDup2, got %v", dup2Rulers["fixedDup"])
	}

	// Verify KCPModeOff forcefully overrides server enableKcp=true / turnOnKcpTunnelForce=true.
	offCfg := BuildGameConfigWithKCP(custom, KCPConfig{Mode: KCPModeOff})
	if offCfg["enableKcp"] != false || offCfg["enableKcpFully"] != false ||
		offCfg["turnOffKcpTunnel"] != true || offCfg["turnOnKcpTunnelForce"] != false {
		t.Fatalf("expected KCPModeOff to override server KCP flags, got %+v", offCfg)
	}
	if _, ok := offCfg["kcpDupRulers"]; ok {
		t.Fatalf("expected kcpDupRulers stripped in KCPModeOff, got %+v", offCfg)
	}
	if _, ok := offCfg["enableKcpTunnel"]; ok {
		t.Fatalf("expected enableKcpTunnel stripped in KCPModeOff")
	}

	// Ensure caller map was never mutated.
	orig := custom["qyproxy_game_config"].(map[string]interface{})
	if orig["enableProxyModeDNS"] != true || orig["enableKcp"] != true {
		t.Fatalf("acctCustom input was mutated: %+v", orig)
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

func TestEffectiveTCPMultipathAndGameConfig(t *testing.T) {
	// Default auto mode with KCP on => 1 TCP + 1 KCP/UDP + nodelay=true.
	cfgAuto := BuildGameConfigWithKCP(nil, KCPConfig{Mode: KCPModeAuto})
	if cfgAuto["nodelay"] != true {
		t.Fatalf("expected nodelay=true, got %v", cfgAuto["nodelay"])
	}
	ht := cfgAuto["hop_tcp_session"].(map[string]interface{})
	if ht["tcp_session_size"] != 1 || ht["udp_session_size"] != 1 {
		t.Fatalf("expected hop_tcp_session={1,1}, got %+v", ht)
	}

	// Dual preset => 2 TCP + 1 KCP/UDP.
	cfgDual := BuildGameConfigWithKCP(nil, KCPConfig{Mode: KCPModeAuto, TCPMultipath: TCPMultipathDual})
	htDual := cfgDual["hop_tcp_session"].(map[string]interface{})
	if htDual["tcp_session_size"] != 2 || htDual["udp_session_size"] != 1 {
		t.Fatalf("expected dual hop_tcp_session={2,1}, got %+v", htDual)
	}

	// TCP2 preset => 2 TCP + 0 UDP.
	cfgTCP2 := BuildGameConfigWithKCP(nil, KCPConfig{Mode: KCPModeAuto, TCPMultipath: TCPMultipathTCP2})
	htTCP2 := cfgTCP2["hop_tcp_session"].(map[string]interface{})
	if htTCP2["tcp_session_size"] != 2 || htTCP2["udp_session_size"] != 0 {
		t.Fatalf("expected tcp2 hop_tcp_session={2,0}, got %+v", htTCP2)
	}

	// Explicit UDP sessions > 0 with TCP off enforces tcp_session_size >= 1.
	mode, tcpSz, udpSz := (KCPConfig{Mode: KCPModeOff, UDPSessions: 9}).EffectiveTCPMultipath()
	if mode != TCPMultipathOff || tcpSz != 1 || udpSz != MaxTCPMultipathLinks {
		t.Fatalf("got (%q, %d, %d), want (off, 1, %d)", mode, tcpSz, udpSz, MaxTCPMultipathLinks)
	}

	// KCPModeOff defaults hop_tcp_session omitted, while nodelay stays true.
	cfgOff := BuildGameConfigWithKCP(map[string]interface{}{
		"qyproxy_game_config": map[string]interface{}{
			"hop_tcp_session": map[string]interface{}{"tcp_session_size": 2, "udp_session_size": 1},
		},
	}, KCPConfig{Mode: KCPModeOff})
	if cfgOff["nodelay"] != true {
		t.Fatalf("expected nodelay=true even when KCP off, got %v", cfgOff["nodelay"])
	}
	if _, ok := cfgOff["hop_tcp_session"]; ok {
		t.Fatalf("expected hop_tcp_session omitted when KCPModeOff, got %+v", cfgOff["hop_tcp_session"])
	}

	// Explicit TCPMultipathOff with KCP on omits hop_tcp_session.
	cfgExplicitOff := BuildGameConfigWithKCP(nil, KCPConfig{Mode: KCPModeAuto, TCPMultipath: TCPMultipathOff})
	if _, ok := cfgExplicitOff["hop_tcp_session"]; ok {
		t.Fatalf("expected hop_tcp_session omitted when TCPMultipathOff, got %+v", cfgExplicitOff["hop_tcp_session"])
	}
}
