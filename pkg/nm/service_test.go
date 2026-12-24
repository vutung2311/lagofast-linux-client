package nm

import (
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/lagofast/lagofast-vpn/pkg/booster"
	"github.com/lagofast/lagofast-vpn/pkg/tunnel"
)

func TestIPToUint32(t *testing.T) {
	ip := net.ParseIP("10.10.10.2")
	val := ipToUint32(ip)
	ip4 := ip.To4()
	expected := uint32(ip4[0]) | uint32(ip4[1])<<8 | uint32(ip4[2])<<16 | uint32(ip4[3])<<24
	if val != expected {
		t.Fatalf("ipToUint32 = %d, want %d", val, expected)
	}
}

func TestParseVPNOptions(t *testing.T) {
	t.Run("defaults for WWM", func(t *testing.T) {
		conn := map[string]map[string]dbus.Variant{
			"vpn": {
				"data": dbus.MakeVariant(map[string]string{
					"game_id": "54758",
				}),
			},
		}
		prof, err := parseVPNOptions(conn)
		if err != nil {
			t.Fatalf("parseVPNOptions failed: %v", err)
		}
		o := prof.Options
		if o.GameID != 54758 || o.ZoneID != 45983 || o.MultiHopMaxLinks != 4 || !o.KCP ||
			o.KCPMode != tunnel.KCPModeAuto || o.KCPTunnels != 0 || o.TCPMultipath != "" ||
			o.Capture != booster.CaptureGame || o.TunName != tunnel.DefaultTunName || o.MTU != tunnel.DefaultMTU {
			t.Fatalf("unexpected defaults: %+v", o)
		}
	})

	t.Run("overrides and secrets", func(t *testing.T) {
		conn := map[string]map[string]dbus.Variant{
			"vpn": {
				"data": dbus.MakeVariant(map[string]string{
					"game_id":     "39900",
					"zone_id":     "1234",
					"node_ip":     "150.109.94.71",
					"multihop":    "1",
					"kcp":           "off",
					"kcp_tunnels":   "4",
					"tcp_multipath": "dual",
					"capture":       "all",
					"game_names":  "cs2.exe;hl2.exe",
					"game_paths":  "/games/cs2.sh;/opt/cs2",
					"tun_name":    "lagofast1",
					"mtu":         "1400",
				}),
				"secrets": dbus.MakeVariant(map[string]string{
					"token": "secret-tok",
				}),
			},
		}
		prof, err := parseVPNOptions(conn)
		if err != nil {
			t.Fatalf("parseVPNOptions failed: %v", err)
		}
		if prof.Token != "secret-tok" {
			t.Fatalf("Token = %q, want secret-tok", prof.Token)
		}
		o := prof.Options
		if o.GameID != 39900 || o.ZoneID != 1234 || o.NodeIP != "150.109.94.71" ||
			o.MultiHopMaxLinks != 1 || o.KCP || o.KCPMode != tunnel.KCPModeOff || o.KCPTunnels != 4 ||
			o.TCPMultipath != tunnel.TCPMultipathDual ||
			o.Capture != booster.CaptureAll ||
			o.TunName != "lagofast1" || o.MTU != 1400 {
			t.Fatalf("unexpected overrides: %+v", o)
		}
		if !reflect.DeepEqual(o.GameNames, []string{"cs2.exe", "hl2.exe"}) {
			t.Fatalf("GameNames = %v", o.GameNames)
		}
		if !reflect.DeepEqual(o.GamePaths, []string{"/games/cs2.sh", "/opt/cs2"}) {
			t.Fatalf("GamePaths = %v", o.GamePaths)
		}
	})

	t.Run("kcp force and dup2 modes", func(t *testing.T) {
		for _, tc := range []struct {
			raw  string
			want tunnel.KCPMode
		}{
			{"force", tunnel.KCPModeForce},
			{"dup2", tunnel.KCPModeDup2},
		} {
			conn := map[string]map[string]dbus.Variant{
				"vpn": {"data": dbus.MakeVariant(map[string]string{"kcp": tc.raw})},
			}
			prof, err := parseVPNOptions(conn)
			if err != nil {
				t.Fatalf("parseVPNOptions(%q) failed: %v", tc.raw, err)
			}
			if !prof.Options.KCP || prof.Options.KCPMode != tc.want {
				t.Fatalf("kcp=%q got (%v, %q), want (true, %q)", tc.raw, prof.Options.KCP, prof.Options.KCPMode, tc.want)
			}
		}
	})

	t.Run("invalid values return errors", func(t *testing.T) {
		badCases := []map[string]string{
			{"game_id": "abc"},
			{"zone_id": "-1"},
			{"mtu": "200"},
			{"capture": "invalid"},
			{"multihop": "bogus"},
			{"kcp": "bogus"},
			{"kcp_tunnels": "0"},
			{"kcp_tunnels": "7"},
			{"kcp_tunnels": "abc"},
			{"tcp_multipath": "bogus"},
		}
		for _, data := range badCases {
			conn := map[string]map[string]dbus.Variant{
				"vpn": {"data": dbus.MakeVariant(data)},
			}
			if _, err := parseVPNOptions(conn); err == nil {
				t.Fatalf("expected error for %v", data)
			}
		}
	})
}

func TestBuildNMConfigs(t *testing.T) {
	info := booster.TunnelInfo{
		GameID:        54758,
		NodeName:      "Singapore-P1738",
		NodeIP:        "150.109.94.71",
		NodeRTT:       32 * time.Millisecond,
		MultiHopLinks: 2,
		TunName:       "lagofast0",
		TunIP:         net.IPv4(10, 10, 10, 2),
		PrefixLen:     24,
		MTU:           1500,
	}

	cfg, ip4 := buildNMConfigs(info)
	if cfg["tundev"].Value() != "lagofast0" {
		t.Fatalf("cfg tundev = %v", cfg["tundev"].Value())
	}
	if cfg["has-ip4"].Value() != true || cfg["can-persist"].Value() != true {
		t.Fatalf("unexpected generic config flags: %+v", cfg)
	}
	if cfg["banner"].Value() == "" {
		t.Fatal("expected non-empty banner")
	}
	if ip4["never-default"].Value() != true || ip4["preserve-routes"].Value() != true {
		t.Fatalf("expected never-default and preserve-routes true, got %+v", ip4)
	}
	if _, hasRoutes := ip4["routes"]; hasRoutes {
		t.Fatalf("expected ip4 routes to be omitted when preserve-routes is true")
	}
	if ip4["address"].Value() != ipToUint32(net.IPv4(10, 10, 10, 2)) {
		t.Fatalf("unexpected address uint32: %v", ip4["address"].Value())
	}
	if ip4["gateway"].Value() != ipToUint32(net.IPv4(150, 109, 94, 71)) {
		t.Fatalf("unexpected gateway uint32: %v", ip4["gateway"].Value())
	}
	if ip4["mtu"].Value() != uint32(1500) || ip4["prefix"].Value() != uint32(24) {
		t.Fatalf("unexpected mtu/prefix: %+v", ip4)
	}
}

func TestConnectCancelsPendingQuitTimer(t *testing.T) {
	s := &PluginService{
		quitCh: make(chan struct{}),
		state:  StateStopped,
	}
	s.releaseAndQuit(80 * time.Millisecond)

	// Calling Connect with invalid config cancels the pending quitTimer from the
	// prior Disconnect instead of refusing with "service process already used".
	badConn := map[string]map[string]dbus.Variant{
		"vpn": {"data": dbus.MakeVariant(map[string]string{"game_id": "bad"})},
	}
	derr := s.Connect(badConn)
	if derr == nil || derr.Name != "org.freedesktop.NetworkManager.VPN.Error.BadArguments" {
		t.Fatalf("expected BadArguments (not already-used refusal), got %v", derr)
	}
	// Disconnect cleans up the new timer cleanly.
	s.releaseAndQuit(20 * time.Millisecond)
	select {
	case <-s.quitCh:
	case <-time.After(time.Second):
		t.Fatal("expected quitCh to close after releaseAndQuit")
	}
}
