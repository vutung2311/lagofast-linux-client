package tunnel

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseDefaultGateway(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		wantGW  string
		wantDev string
		wantErr bool
	}{
		{
			name:    "standard single default",
			in:      "default via 192.168.88.1 dev wlan0 proto dhcp src 192.168.88.17 metric 600\n",
			wantGW:  "192.168.88.1",
			wantDev: "wlan0",
		},
		{
			name:    "skips gateway-less tunnel default route on first line",
			in:      "default dev wt0 scope link\ndefault via 192.168.88.1 dev wlan0 metric 600\n",
			wantGW:  "192.168.88.1",
			wantDev: "wlan0",
		},
		{
			name:    "no usable default route",
			in:      "default dev wt0 scope link\n",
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
			gw, dev, err := parseDefaultGateway(tc.in)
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
		"route replace 150.109.94.71/32 via 192.168.88.1 dev wlan0",
		"route replace 43.153.212.197/32 via 192.168.88.1 dev wlan0",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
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
	if cfg["enableKcp"] != true || cfg["enableKcpFully"] != true || cfg["enableKcpTunnel"] != true {
		t.Fatalf("expected KCP enabled, got %+v", cfg)
	}
	if _, ok := cfg["kcpDupRulers"]; !ok {
		t.Fatalf("expected kcpDupRulers present when kcpEnabled=true")
	}

	noKCP := BuildGameConfig(custom, false)
	if _, ok := noKCP["kcpDupRulers"]; ok {
		t.Fatalf("expected kcpDupRulers omitted when kcpEnabled=false")
	}
}
