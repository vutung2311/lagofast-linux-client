package tunnel

import (
	"fmt"
	"math"
	"strings"
)

// KCPMode controls how QyProxy schedules KCP encapsulation and redundant packet duplication.
type KCPMode string

const (
	// KCPModeAuto forces the KCP tunnel active (working around the SDK's broken
	// internal SessionPingProxyManager) and uses adaptive duplication ladders fed
	// by live RTT variance and packet loss telemetry.
	KCPModeAuto KCPMode = "auto"

	// KCPModeForce forces always-on 1x KCP ARQ (fast retransmit, zero bandwidth
	// duplication) across both multi-hop and single-hop UDP/ICMP flows.
	KCPModeForce KCPMode = "force"

	// KCPModeDup2 forces always-on 2x packet duplication on every KCP packet for
	// persistently lossy Wi-Fi or cellular links.
	KCPModeDup2 KCPMode = "dup2"

	// KCPModeOff explicitly disables KCP and KCP tunneling, leaving standard
	// UDP/TCP tunnel forwarding active.
	KCPModeOff KCPMode = "off"
)

const (
	DefaultKCPTunnelCount   = 3
	MinKCPTunnelCount       = 1
	MaxKCPTunnelCount       = 6
	DefaultKCPAliveDeadline = 30
)

// KCPConfig specifies client-side QyProxy KCP behavior and tunnel pool sizing.
type KCPConfig struct {
	Mode          KCPMode
	TunnelCount   int // 0 preserves valid server tuning or defaults to DefaultKCPTunnelCount
	AliveDeadline int // 0 preserves valid server tuning or defaults to DefaultKCPAliveDeadline
}

// Normalize returns a canonical copy of KCPConfig with defaults and bounds applied.
func (c KCPConfig) Normalize() KCPConfig {
	out := c
	switch strings.ToLower(strings.TrimSpace(string(out.Mode))) {
	case "":
		out.Mode = KCPModeAuto
	case string(KCPModeAuto):
		out.Mode = KCPModeAuto
	case string(KCPModeForce):
		out.Mode = KCPModeForce
	case string(KCPModeDup2):
		out.Mode = KCPModeDup2
	case string(KCPModeOff):
		out.Mode = KCPModeOff
	}
	if out.TunnelCount > 0 {
		if out.TunnelCount < MinKCPTunnelCount {
			out.TunnelCount = MinKCPTunnelCount
		} else if out.TunnelCount > MaxKCPTunnelCount {
			out.TunnelCount = MaxKCPTunnelCount
		}
	}
	return out
}

// Enabled reports whether KCP should be active.
func (c KCPConfig) Enabled() bool {
	return c.Normalize().Mode != KCPModeOff
}

// EffectiveTunnelCount returns the resolved KCP tunnel pool size.
func (c KCPConfig) EffectiveTunnelCount() int {
	n := c.Normalize()
	if n.Mode == KCPModeOff {
		return 0
	}
	if n.TunnelCount > 0 {
		return n.TunnelCount
	}
	return DefaultKCPTunnelCount
}

// ParseKCPMode parses a CLI, NetworkManager, or UI KCP mode string.
func ParseKCPMode(raw string) (KCPMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto", "on", "true", "1", "yes":
		return KCPModeAuto, nil
	case "force", "always", "arq":
		return KCPModeForce, nil
	case "dup2", "aggressive", "lossy":
		return KCPModeDup2, nil
	case "off", "false", "0", "no":
		return KCPModeOff, nil
	default:
		return "", fmt.Errorf("invalid kcp mode %q (expected auto, force, dup2, or off)", raw)
	}
}

// DefaultKCPDupRulers returns the default 4-tier adaptive duplication ladder
// matching QyProxy's KcpVO::setKcpDup thresholds.
func DefaultKCPDupRulers() []map[string]interface{} {
	return []map[string]interface{}{
		{"delayVariance": 1.5, "lostRate": 2, "dup": 2},
		{"delayVariance": 5.5, "lostRate": 5, "dup": 3},
		{"delayVariance": 10.5, "lostRate": 10, "dup": 4},
		{"delayVariance": 80.0, "lostRate": 15, "dup": 5},
	}
}

// FormatKCPMetricsJSON builds the QyProxyClient::setConfigProcessing payload
// expected by socks5Client::setConfigProcessingCallBack and KcpVO::setKcpDup.
func FormatKCPMetricsJSON(delayVarianceMs, lostRatePct float64) string {
	if math.IsNaN(delayVarianceMs) || math.IsInf(delayVarianceMs, 0) || delayVarianceMs < 0 {
		delayVarianceMs = 0
	}
	if math.IsNaN(lostRatePct) || math.IsInf(lostRatePct, 0) || lostRatePct < 0 {
		lostRatePct = 0
	} else if lostRatePct > 100 {
		lostRatePct = 100
	}
	return fmt.Sprintf(`{"operations":[{"type":"dup","value":{"delayVariance":%.2f,"lostRate":%.2f}}]}`, delayVarianceMs, lostRatePct)
}

// BuildGameConfigWithKCP constructs customProfile.qyproxy_game_config, merging
// server-supplied settings without mutating acctCustom, stripping dead keys,
// applying KCP tunnel/duplication options, and pinning client-safety overrides.
func BuildGameConfigWithKCP(acctCustom map[string]interface{}, kcpCfg KCPConfig) map[string]interface{} {
	gameConfig := map[string]interface{}{
		"confuse":            7,
		"enableProxyModeDNS": false,
		"enableUdpTunnel":    true,
		"nat_open":           false,
	}
	if acctCustom != nil {
		if gc, ok := acctCustom["qyproxy_game_config"].(map[string]interface{}); ok {
			for k, v := range gc {
				gameConfig[k] = v
			}
		}
	}

	// Dead key never read by libproxy.so; remove even if server supplied it.
	delete(gameConfig, "enableKcpTunnel")

	cfg := kcpCfg.Normalize()
	if cfg.Mode == KCPModeOff {
		gameConfig["enableKcp"] = false
		gameConfig["enableKcpFully"] = false
		gameConfig["turnOffKcpTunnel"] = true
		gameConfig["turnOnKcpTunnelForce"] = false
		delete(gameConfig, "kcpDupRulers")
	} else {
		gameConfig["enableUdpTunnel"] = true
		gameConfig["enableTcpClose"] = true
		gameConfig["enableTcpTimeout"] = false
		gameConfig["enableKcp"] = true
		gameConfig["enableKcpFully"] = true
		gameConfig["turnOffKcpTunnel"] = false
		gameConfig["turnOnKcpTunnelForce"] = true

		tunnelCount := cfg.TunnelCount
		if tunnelCount <= 0 {
			if srvCount, ok := extractInt(gameConfig["tunnelCount"]); ok && srvCount >= 2 && srvCount <= MaxKCPTunnelCount {
				tunnelCount = srvCount
			} else {
				tunnelCount = DefaultKCPTunnelCount
			}
		}
		gameConfig["tunnelCount"] = tunnelCount

		aliveDeadline := cfg.AliveDeadline
		if aliveDeadline <= 0 {
			if srvDeadline, ok := extractInt(gameConfig["kcpAliveDeadline"]); ok && srvDeadline > 0 {
				aliveDeadline = srvDeadline
			} else {
				aliveDeadline = DefaultKCPAliveDeadline
			}
		}
		gameConfig["kcpAliveDeadline"] = aliveDeadline

		switch cfg.Mode {
		case KCPModeForce:
			gameConfig["kcpDupRulers"] = map[string]interface{}{
				"fixedDup": 1,
			}
		case KCPModeDup2:
			gameConfig["kcpDupRulers"] = map[string]interface{}{
				"fixedDup": 2,
			}
		default: // KCPModeAuto
			var rulers interface{}
			if existing, ok := gameConfig["kcpDupRulers"].(map[string]interface{}); ok {
				switch r := existing["rulers"].(type) {
				case []interface{}:
					if len(r) > 0 {
						rulers = append([]interface{}(nil), r...)
					}
				case []map[string]interface{}:
					if len(r) > 0 {
						rulers = append([]map[string]interface{}(nil), r...)
					}
				}
			}
			if rulers == nil {
				rulers = DefaultKCPDupRulers()
			}
			gameConfig["kcpDupRulers"] = map[string]interface{}{
				"fixedDup": 0,
				"rulers":   rulers,
			}
		}
	}

	// For PC games connecting directly by IP rather than DNS fake-IP,
	// enableProxyModeDNS MUST be false so lwIP does not drop direct IP sessions.
	gameConfig["enableProxyModeDNS"] = false
	// DEBUG logging makes the native engine write synchronously from its packet
	// threads. Pin after merging; set LAGOFAST_NATIVE_DEBUG=1 to diagnose.
	gameConfig["log_level"] = NativeLogLevel()
	return gameConfig
}

func extractInt(v interface{}) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		return int(n), true
	default:
		return 0, false
	}
}
