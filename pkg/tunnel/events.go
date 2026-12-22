package tunnel

import (
	"encoding/json"
	"strings"
	"time"
)

// EngineEvent represents one event emitted by QyProxyClient::event_callback.
type EngineEvent struct {
	Code  int
	Sub   int
	Value int
	S1    string
	S2    string
	S3    string
}

// DelaySnapshot holds the latest engine-measured local and tunnel latency/loss metrics.
type DelaySnapshot struct {
	LocalDelayMs  int
	LocalLossPct  int
	TunnelDelayMs int
	TunnelLossPct int
	RelayIP       string
	UpdatedAt     time.Time
}

// ParseDelayEvent parses an ADDITIONAL_NODE_UPLOAD DELAY_DETECTION_CURRENT event.
func ParseDelayEvent(ev EngineEvent) (DelaySnapshot, bool) {
	if ev.S2 != "ADDITIONAL_NODE_UPLOAD" || strings.TrimSpace(ev.S1) == "" {
		return DelaySnapshot{}, false
	}
	var payload struct {
		EventName string `json:"eventName"`
		Data      struct {
			Local struct {
				Delay struct {
					Value int `json:"value"`
				} `json:"delay"`
				PackLoss struct {
					Value int `json:"value"`
				} `json:"pack_loss"`
				IP string `json:"ip"`
			} `json:"local"`
			Tunnel struct {
				Delay struct {
					Value int `json:"value"`
				} `json:"delay"`
				PackLoss struct {
					Value int `json:"value"`
				} `json:"pack_loss"`
				IP string `json:"ip"`
			} `json:"tunnel"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(ev.S1), &payload); err != nil {
		return DelaySnapshot{}, false
	}
	if payload.EventName != "DELAY_DETECTION_CURRENT" {
		return DelaySnapshot{}, false
	}
	relayIP := payload.Data.Tunnel.IP
	if relayIP == "" {
		relayIP = payload.Data.Local.IP
	}
	return DelaySnapshot{
		LocalDelayMs:  payload.Data.Local.Delay.Value,
		LocalLossPct:  payload.Data.Local.PackLoss.Value,
		TunnelDelayMs: payload.Data.Tunnel.Delay.Value,
		TunnelLossPct: payload.Data.Tunnel.PackLoss.Value,
		RelayIP:       relayIP,
		UpdatedAt:     time.Now(),
	}, true
}

// IsAuthFailureEvent reports whether ev signals an authentication or forced-offline failure.
func IsAuthFailureEvent(ev EngineEvent) bool {
	return ev.S2 == "AUTH_FAILED" || ev.S2 == "FORCE_OFFLINE"
}

// ClassifyFatalEvent returns a non-empty reason and fatal=true when ev signals
// an unrecoverable engine session termination.
func ClassifyFatalEvent(ev EngineEvent) (reason string, fatal bool) {
	switch ev.S2 {
	case "AUTH_FAILED", "FORCE_OFFLINE", "DISCONNECTED", "CONNECTED_TIMEOUT", "CONNECTING_TIMEOUT":
		if ev.S1 != "" {
			return ev.S2 + ": " + ev.S1, true
		}
		return ev.S2, true
	default:
		return "", false
	}
}
