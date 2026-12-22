package booster

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// DefaultStatusFile holds live zero-overhead telemetry written atomically by the
// active tunnel runtime for `lagofast status` and the KDE Plasma 6 UI widget.
const DefaultStatusFile = "/run/lagofast/status.json"

// LiveStatus captures the active tunnel's configuration, gateway, engine state,
// and latest latency/loss telemetry without requiring synchronous native DEBUG logging.
type LiveStatus struct {
	Active          bool      `json:"active"`
	GameID          int       `json:"game_id"`
	ZoneID          int       `json:"zone_id"`
	TunName         string    `json:"tun_name"`
	TunIP           string    `json:"tun_ip"`
	MTU             int       `json:"mtu"`
	RouteCount      int       `json:"route_count"`
	NodeName        string    `json:"node_name,omitempty"`
	NodeIP          string    `json:"node_ip"`
	MultiHopLinks   int       `json:"multihop_links"`
	MultiHopSummary string    `json:"multihop_summary,omitempty"`
	KCPMode         string    `json:"kcp_mode"`
	KCPTunnels      int       `json:"kcp_tunnels"`
	TCPMultipath    string    `json:"tcp_multipath"`
	TCPSessions     int       `json:"tcp_sessions"`
	UDPSessions     int       `json:"udp_sessions"`
	CaptureMode     string    `json:"capture_mode"`
	CaptureGroup    string    `json:"capture_group,omitempty"`
	GatewayIP       string    `json:"gateway_ip,omitempty"`
	GatewayIface    string    `json:"gateway_iface,omitempty"`
	EngineMode      string    `json:"engine_mode,omitempty"`
	EngineState     string    `json:"engine_state,omitempty"`
	LocalDelayMs    int       `json:"local_delay_ms"`
	TunnelDelayMs   int       `json:"tunnel_delay_ms"`
	TunnelLossPct   int       `json:"tunnel_loss_pct"`
	JitterMs        float64   `json:"jitter_ms"`
	MonitorLossPct  float64   `json:"monitor_loss_pct"`
	StartedAt       time.Time `json:"started_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// WriteLiveStatus atomically writes st as JSON to path (default DefaultStatusFile).
func WriteLiveStatus(path string, st LiveStatus) error {
	if path == "" {
		path = DefaultStatusFile
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	if st.UpdatedAt.IsZero() {
		st.UpdatedAt = time.Now()
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	f, err := os.CreateTemp(dir, ".status-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0644); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ReadLiveStatus reads and decodes the live status file from path (default DefaultStatusFile).
func ReadLiveStatus(path string) (*LiveStatus, error) {
	if path == "" {
		path = DefaultStatusFile
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st LiveStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// RemoveLiveStatus removes path (default DefaultStatusFile) on disconnect.
func RemoveLiveStatus(path string) {
	if path == "" {
		path = DefaultStatusFile
	}
	_ = os.Remove(path)
}
