package booster

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLiveStatusRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.json")
	want := LiveStatus{
		Active:        true,
		GameID:        54758,
		ZoneID:        45983,
		TunName:       "lagofast0",
		TunIP:         "10.10.10.2",
		MTU:           1500,
		RouteCount:    14,
		NodeName:      "Singapore",
		NodeIP:        "43.153.195.187",
		MultiHopLinks: 2,
		KCPMode:       "auto",
		KCPTunnels:    3,
		TCPMultipath:  "kcp",
		TCPSessions:   1,
		UDPSessions:   1,
		CaptureMode:   "game",
		CaptureGroup:  "lagofast.slice",
		GatewayIP:     "192.168.88.1",
		GatewayIface:  "wlan0",
		EngineState:   "CONNECTED",
		LocalDelayMs:  6,
		TunnelDelayMs: 31,
		TunnelLossPct: 0,
		JitterMs:      0.8,
		StartedAt:     time.Now().Truncate(time.Second),
	}

	if err := WriteLiveStatus(path, want); err != nil {
		t.Fatalf("WriteLiveStatus failed: %v", err)
	}
	got, err := ReadLiveStatus(path)
	if err != nil {
		t.Fatalf("ReadLiveStatus failed: %v", err)
	}
	if !got.Active || got.GameID != want.GameID || got.TunnelDelayMs != want.TunnelDelayMs ||
		got.KCPMode != want.KCPMode || got.TCPMultipath != want.TCPMultipath ||
		got.GatewayIface != want.GatewayIface || got.UpdatedAt.IsZero() {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}

	RemoveLiveStatus(path)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected status file removed, stat err=%v", err)
	}
}
