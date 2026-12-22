package booster

import (
	"net"
	"testing"
	"time"

	"github.com/lagofast/lagofast-vpn/pkg/procscope"
	"github.com/lagofast/lagofast-vpn/pkg/tunnel"
)

func TestParseCaptureMode(t *testing.T) {
	cases := []struct {
		in      string
		want    CaptureMode
		wantErr bool
	}{
		{"", CaptureGame, false},
		{"game", CaptureGame, false},
		{"PROCESS", CaptureGame, false},
		{"app", CaptureGame, false},
		{"all", CaptureAll, false},
		{"System", CaptureAll, false},
		{"global", CaptureAll, false},
		{"bogus", "", true},
	}
	for _, tc := range cases {
		got, err := ParseCaptureMode(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseCaptureMode(%q) = %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ParseCaptureMode(%q) = (%q, %v), want %q", tc.in, got, err, tc.want)
		}
	}
}

func TestResolveCaptureMatcherPresetsAndOverrides(t *testing.T) {
	wwmMatcher := ResolveCaptureMatcher(54758, nil, nil)
	if wwmMatcher.Empty() {
		t.Fatal("WWM (54758) should have built-in preset matcher")
	}
	if !wwmMatcher.Match(procscope.Process{Comm: "wwm.exe", Argv: []string{"D:\\Games\\wwm.exe"}}) {
		t.Fatal("preset matcher did not match wwm.exe")
	}

	unknownEmpty := ResolveCaptureMatcher(99999, nil, nil)
	if !unknownEmpty.Empty() {
		t.Fatal("unknown game without overrides should produce empty matcher")
	}

	custom := ResolveCaptureMatcher(99999, []string{"cs2.exe"}, []string{"/games/cs2/cs2.sh"})
	if custom.Empty() {
		t.Fatal("custom names/paths should produce non-empty matcher")
	}
	if !custom.Match(procscope.Process{Argv: []string{"bash", "/games/cs2/cs2.sh"}}) {
		t.Fatal("custom matcher did not match launch script path")
	}
}

func TestBuildTunnelConfig(t *testing.T) {
	cfg := BuildTunnelConfig(TunnelConfigParams{
		NodeIP:      "150.109.94.71",
		NodePort:    9993,
		GroupID:     320,
		Token:       "tok-1",
		AccountName: "acct",
		PlainPwd:    "secret",
		ZoneID:      45983,
		ZoneFlag:    "sg",
		TunName:     "lagofast0",
		GameID:      54758,
		KCP:         true,
		MultiLinks: []map[string]interface{}{
			{"server": "216.133.159.134", "port": 22565},
		},
	})

	srv := cfg["server"].(map[string]interface{})
	if srv["address"] != "150.109.94.71" || srv["port"] != 9993 {
		t.Fatalf("unexpected server config: %+v", srv)
	}
	client := cfg["client"].(map[string]interface{})
	if client["group_id"] != "320" || client["enableLwip"] != true || client["tunId"] != "lagofast0" {
		t.Fatalf("unexpected client config: %+v", client)
	}
	if _, ok := cfg["multiLink"]; !ok {
		t.Fatal("expected multiLink key when MultiLinks provided")
	}
	customProfile := cfg["customProfile"].(map[string]interface{})
	gc := customProfile["qyproxy_game_config"].(map[string]interface{})
	if gc["enableKcp"] != true || gc["turnOnKcpTunnelForce"] != true {
		t.Fatalf("expected enableKcp=true and turnOnKcpTunnelForce=true, got %+v", gc)
	}

	forceCfg := BuildTunnelConfig(TunnelConfigParams{
		NodeIP:       "1.2.3.4",
		NodePort:     9993,
		GameID:       1,
		KCPMode:      tunnel.KCPModeForce,
		KCPTunnels:   4,
		TCPMultipath: tunnel.TCPMultipathDual,
	})
	forceGC := forceCfg["customProfile"].(map[string]interface{})["qyproxy_game_config"].(map[string]interface{})
	if forceGC["tunnelCount"] != 4 {
		t.Fatalf("expected tunnelCount=4, got %v", forceGC["tunnelCount"])
	}
	if forceGC["kcpDupRulers"].(map[string]interface{})["fixedDup"] != 1 {
		t.Fatalf("expected fixedDup=1 for KCPModeForce, got %+v", forceGC["kcpDupRulers"])
	}
	if forceGC["nodelay"] != true {
		t.Fatalf("expected nodelay=true, got %+v", forceGC)
	}
	ht := forceGC["hop_tcp_session"].(map[string]interface{})
	if ht["tcp_session_size"] != 2 || ht["udp_session_size"] != 1 {
		t.Fatalf("expected hop_tcp_session={2,1} for dual, got %+v", ht)
	}

	noMH := BuildTunnelConfig(TunnelConfigParams{NodeIP: "1.2.3.4", NodePort: 9993, GameID: 1, KCP: false})
	if _, ok := noMH["multiLink"]; ok {
		t.Fatal("expected multiLink omitted when MultiLinks empty")
	}
}

func TestBuildBanner(t *testing.T) {
	b1 := BuildBanner(TunnelInfo{
		GameID:        54758,
		NodeName:      "Singapore-P1738",
		NodeIP:        "150.109.94.71",
		MultiHopLinks: 2,
		TunIP:         net.IPv4(10, 10, 10, 2),
	})
	want1 := "LagoFast Game 54758: Singapore-P1738 [150.109.94.71] (multi-hop: 2 links)"
	if b1 != want1 {
		t.Fatalf("BuildBanner multi-hop = %q, want %q", b1, want1)
	}

	b2 := BuildBanner(TunnelInfo{
		GameID:  54758,
		NodeIP:  "43.153.212.197",
		NodeRTT: 32 * time.Millisecond,
	})
	want2 := "LagoFast Game 54758: 43.153.212.197 (32ms)"
	if b2 != want2 {
		t.Fatalf("BuildBanner single = %q, want %q", b2, want2)
	}
}
