package tunnel

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseDefaultGatewayFromProc(t *testing.T) {
	header := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
	tests := []struct {
		name    string
		in      string
		wantGW  string
		wantDev string
		wantErr bool
	}{
		{
			name:    "standard single default",
			in:      header + "wlan0\t00000000\t0158A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n",
			wantGW:  "192.168.88.1",
			wantDev: "wlan0",
		},
		{
			name: "skips gateway-less tunnel route and picks lowest metric",
			in: header +
				"wt0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n" +
				"wlan0\t00000000\t0158A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
				"eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
			wantGW:  "192.168.1.1",
			wantDev: "eth0",
		},
		{
			name:    "no usable default route",
			in:      header + "wt0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n",
			wantErr: true,
		},
		{
			name:    "empty output",
			in:      "",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gw, dev, err := ParseDefaultGatewayFromProc(strings.NewReader(tc.in))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got gw=%q dev=%q", gw, dev)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gw != tc.wantGW || dev != tc.wantDev {
				t.Fatalf("got (%q, %q), want (%q, %q)", gw, dev, tc.wantGW, tc.wantDev)
			}
		})
	}
}

func TestRouteBatch(t *testing.T) {
	got := RouteBatch("replace", []string{"150.109.94.71/32", "bad", "43.153.212.197/32"}, "192.168.88.1", "wlan0")
	want := []string{
		"route replace 150.109.94.71/32 via 192.168.88.1 dev wlan0 quickack 1",
		"route replace 43.153.212.197/32 via 192.168.88.1 dev wlan0 quickack 1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("replace got %q, want %q", got, want)
	}

	gotDel := RouteBatch("del", []string{"150.109.94.71/32"}, "192.168.88.1", "wlan0")
	wantDel := []string{
		"route del 150.109.94.71/32 via 192.168.88.1 dev wlan0",
	}
	if !reflect.DeepEqual(gotDel, wantDel) {
		t.Fatalf("del got %q, want %q", gotDel, wantDel)
	}
}

func TestTunRouteBatch(t *testing.T) {
	gotMain := TunRouteBatch("replace", "lagofast0", 0, []string{"47.84.0.0/16", "bad"})
	wantMain := []string{"route replace 47.84.0.0/16 dev lagofast0 metric 50 quickack 1"}
	if !reflect.DeepEqual(gotMain, wantMain) {
		t.Fatalf("main replace got %q, want %q", gotMain, wantMain)
	}

	gotMainDel := TunRouteBatch("del", "lagofast0", 0, []string{"47.84.0.0/16"})
	wantMainDel := []string{"route del 47.84.0.0/16 dev lagofast0 metric 50"}
	if !reflect.DeepEqual(gotMainDel, wantMainDel) {
		t.Fatalf("main del got %q, want %q", gotMainDel, wantMainDel)
	}

	gotPolicy := TunRouteBatch("replace", "lagofast0", ScopeRouteTable, []string{"47.84.0.0/16"})
	wantPolicy := []string{"route replace 47.84.0.0/16 dev lagofast0 table 19527 quickack 1"}
	if !reflect.DeepEqual(gotPolicy, wantPolicy) {
		t.Fatalf("policy replace got %q, want %q", gotPolicy, wantPolicy)
	}

	gotPolicyDel := TunRouteBatch("del", "lagofast0", ScopeRouteTable, []string{"47.84.0.0/16"})
	wantPolicyDel := []string{"route del 47.84.0.0/16 dev lagofast0 table 19527"}
	if !reflect.DeepEqual(gotPolicyDel, wantPolicyDel) {
		t.Fatalf("policy del got %q, want %q", gotPolicyDel, wantPolicyDel)
	}
}

func TestWriteAndRemoveActiveSubnets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "subnets")
	cidrs := []string{"47.84.0.0/16", "not-a-cidr", "8.212.0.0/16"}
	if err := WriteActiveSubnets(path, cidrs); err != nil {
		t.Fatalf("WriteActiveSubnets failed: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	want := "47.84.0.0/16\n8.212.0.0/16\n"
	if string(got) != want {
		t.Fatalf("got %q, want %q", string(got), want)
	}
	RemoveActiveSubnets(path)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected subnets file to be removed, stat err=%v", err)
	}
}

func TestBuildGameConfig(t *testing.T) {
	custom := map[string]interface{}{
		"qyproxy_game_config": map[string]interface{}{
			"enableProxyModeDNS": true,
			"log_level":          "DEBUG",
			"confuse":            9,
		},
	}
	cfg := BuildGameConfig(custom, true)
	if cfg["enableProxyModeDNS"] != false {
		t.Fatalf("expected enableProxyModeDNS=false, got %v", cfg["enableProxyModeDNS"])
	}
	if cfg["confuse"] != 9 {
		t.Fatalf("expected server confuse=9 preserved, got %v", cfg["confuse"])
	}
	if cfg["enableKcp"] != true || cfg["enableKcpFully"] != true ||
		cfg["turnOnKcpTunnelForce"] != true || cfg["turnOffKcpTunnel"] != false {
		t.Fatalf("expected KCP enabled with turnOnKcpTunnelForce=true, got %+v", cfg)
	}
	if _, ok := cfg["enableKcpTunnel"]; ok {
		t.Fatalf("expected dead enableKcpTunnel key omitted, got %+v", cfg)
	}
	if cfg["tunnelCount"] != DefaultKCPTunnelCount || cfg["kcpAliveDeadline"] != DefaultKCPAliveDeadline {
		t.Fatalf("expected default tunnelCount=%d and kcpAliveDeadline=%d, got %v / %v",
			DefaultKCPTunnelCount, DefaultKCPAliveDeadline, cfg["tunnelCount"], cfg["kcpAliveDeadline"])
	}
	if _, ok := cfg["kcpDupRulers"]; !ok {
		t.Fatalf("expected kcpDupRulers present when kcpEnabled=true")
	}

	noKCP := BuildGameConfig(custom, false)
	if noKCP["enableKcp"] != false || noKCP["turnOffKcpTunnel"] != true || noKCP["turnOnKcpTunnelForce"] != false {
		t.Fatalf("expected KCP disabled with turnOffKcpTunnel=true, got %+v", noKCP)
	}
	if _, ok := noKCP["kcpDupRulers"]; ok {
		t.Fatalf("expected kcpDupRulers omitted when kcpEnabled=false")
	}
}
