package booster

import (
	"net"
	"testing"
	"time"

	"github.com/lagofast/lagofast-vpn/pkg/procscope"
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
