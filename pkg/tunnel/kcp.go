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
	DefaultKCPTunnelCount       = 3
	MinKCPTunnelCount           = 1
	MaxKCPTunnelCount           = 6
	DefaultKCPAliveDeadline     = 30
	DefaultTCPMultipathTCPLinks = 1
	DefaultTCPMultipathUDPLinks = 1
	MaxTCPMultipathLinks        = 4
)

// TCPMultipathMode configures QyProxy's HopTransportTcp (hop_tcp_session),
// racing a TCP stream across parallel TCP and TCP-over-KCP-UDP links with
// deduplication and reordering in processOutOfOrderBuffer.
type TCPMultipathMode string

const (
	// TCPMultipathKCP opens 1 TCP + 1 KCP/UDP link.
	TCPMultipathKCP TCPMultipathMode = "kcp"
	// TCPMultipathDual opens 2 TCP + 1 KCP/UDP links.
	TCPMultipathDual TCPMultipathMode = "dual"
	// TCPMultipathTCP2 opens 2 parallel TCP links (no UDP/KCP leg).
	TCPMultipathTCP2 TCPMultipathMode = "tcp2"
	// TCPMultipathOff uses a single standard HopTunnelTcp connection.
	TCPMultipathOff TCPMultipathMode = "off"
)

// ParseTCPMultipathMode parses a CLI, NetworkManager, or UI tcp_multipath value.
func ParseTCPMultipathMode(raw string) (TCPMultipathMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto", "kcp", "on", "true", "1", "yes":
		return TCPMultipathKCP, nil
	case "dual", "2+1":
		return TCPMultipathDual, nil
	case "tcp2", "tcp":
		return TCPMultipathTCP2, nil
	case "off", "false", "0", "no":
		return TCPMultipathOff, nil
	default:
		return "", fmt.Errorf("invalid tcp_multipath mode %q (expected kcp, dual, tcp2, or off)", raw)
	}
}

// KCPConfig specifies client-side QyProxy KCP behavior, tunnel pool sizing,
// and TCP multipath (hop_tcp_session) configuration.
type KCPConfig struct {
	Mode          KCPMode
	TunnelCount   int              // 0 preserves valid server tuning or defaults to DefaultKCPTunnelCount
	AliveDeadline int              // 0 preserves valid server tuning or defaults to DefaultKCPAliveDeadline
	TCPMultipath  TCPMultipathMode // empty defaults to TCPMultipathKCP when Mode != KCPModeOff, else TCPMultipathOff
	TCPSessions   int              // optional explicit override clamped [0, MaxTCPMultipathLinks]
	UDPSessions   int              // optional explicit override clamped [0, MaxTCPMultipathLinks]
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
	switch strings.ToLower(strings.TrimSpace(string(out.TCPMultipath))) {
	case "":
		out.TCPMultipath = ""
	case string(TCPMultipathKCP):
		out.TCPMultipath = TCPMultipathKCP
	case string(TCPMultipathDual):
		out.TCPMultipath = TCPMultipathDual
	case string(TCPMultipathTCP2):
		out.TCPMultipath = TCPMultipathTCP2
	case string(TCPMultipathOff):
		out.TCPMultipath = TCPMultipathOff
	}
	if out.TCPSessions > MaxTCPMultipathLinks {
		out.TCPSessions = MaxTCPMultipathLinks
	} else if out.TCPSessions < 0 {
		out.TCPSessions = 0
	}
	if out.UDPSessions > MaxTCPMultipathLinks {
		out.UDPSessions = MaxTCPMultipathLinks
	} else if out.UDPSessions < 0 {
		out.UDPSessions = 0
	}
	return out
}

// EffectiveTCPMultipath resolves the TCP multipath preset and link counts
// for QyProxy's hop_tcp_session config.
func (c KCPConfig) EffectiveTCPMultipath() (mode TCPMultipathMode, tcpSize, udpSize int) {
	n := c.Normalize()
	mode = n.TCPMultipath
	if mode == "" {
		if n.Mode != KCPModeOff {
			mode = TCPMultipathKCP
		} else {
			mode = TCPMultipathOff
		}
	}
	switch mode {
	case TCPMultipathKCP:
		tcpSize, udpSize = DefaultTCPMultipathTCPLinks, DefaultTCPMultipathUDPLinks
	case TCPMultipathDual:
		tcpSize, udpSize = 2, 1
	case TCPMultipathTCP2:
		tcpSize, udpSize = 2, 0
	default:
		mode = TCPMultipathOff
		tcpSize, udpSize = 0, 0
	}
	if n.TCPSessions > 0 {
		tcpSize = n.TCPSessions
	}
	if n.UDPSessions > 0 {
		udpSize = n.UDPSessions
	}
	if udpSize > 0 && tcpSize == 0 {
		// HopControlSession::connect only enters createMultiTcpTransport when tcp_session_size > 0.
		tcpSize = 1
	}
	return mode, tcpSize, udpSize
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
