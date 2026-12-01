package tunnel

import (
	"encoding/json"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func jsonString(v string) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestEngine_Lifecycle starts the real engine against a production relay, so it
// only runs with LAGOFAST_LIVE_TESTS=1 and the caller's own credentials in
// LAGOFAST_TEST_TOKEN, LAGOFAST_TEST_ACCOUNT and LAGOFAST_TEST_ACCT_PASSWORD.
func TestEngine_Lifecycle(t *testing.T) {
	if os.Getenv("LAGOFAST_LIVE_TESTS") != "1" {
		t.Skip("live engine test; set LAGOFAST_LIVE_TESTS=1 to run")
	}
	token, account, acctPwd := os.Getenv("LAGOFAST_TEST_TOKEN"), os.Getenv("LAGOFAST_TEST_ACCOUNT"), os.Getenv("LAGOFAST_TEST_ACCT_PASSWORD")
	if token == "" || account == "" || acctPwd == "" {
		t.Skip("set LAGOFAST_TEST_TOKEN, LAGOFAST_TEST_ACCOUNT and LAGOFAST_TEST_ACCT_PASSWORD to run")
	}
	libDir := os.Getenv("LAGOFAST_LIB_DIR")
	if libDir == "" {
		libDir = "/usr/lib/lagofast"
	}

	// Create mock socketpair to simulate TUN fd
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("Socketpair failed: %v", err)
	}
	defer syscall.Close(fds[0])
	defer syscall.Close(fds[1])

	err = DefaultEngine.Init(libDir)
	if err != nil {
		t.Fatalf("Engine init failed: %v", err)
	}

	configJSON := `{
		"server":{"address":"43.153.212.197","port":9993},
		"client":{
			"protocol":"UDP",
			"group_id":"320",
			"login_token":@TOKEN@,
			"username":@ACCOUNT@,
			"password":@PASSWORD@,
			"client_type":20,
			"eventId":12345678,
			"sn":"c7a544b6-7917-488b-b892-06b297b1028b",
			"mode":1,
			"serverid":45983,
			"product_line":{"type":"lagofast-android","version":"2.2.0.0"},
			"select_zone_flag":"sg",
			"sessionSize":0,
			"enableSpeedCounter":false,
			"ping_full_link":false,
			"enableLwip":true,
			"network_way":"WIFI",
			"enableFineDivert":false,
			"tunId":"lagofast0"
		},
		"gameinfo":{"game_id":54758},
		"divert":{
			"confVersion":"1.0",
			"apiVersion":"1.0",
			"dns":{"defaultOutTag":"direct","servers":[{"outTag":"direct","domains":["*"]}]},
			"routing":{"defaultOutTag":"proxy","rules":[]}
		},
		"customProfile":{"qyproxy_config":{"game_area":"sg"},"qyproxy_game_config":{"confuse":7,"enableProxyModeDNS":true,"enableUdpTunnel":true,"log_level":"DEBUG","nat_open":false}}
	}`

	configJSON = strings.NewReplacer(
		"@TOKEN@", jsonString(token),
		"@ACCOUNT@", jsonString(account),
		"@PASSWORD@", jsonString(acctPwd),
	).Replace(configJSON)

	err = DefaultEngine.Start(configJSON, fds[0])
	if err != nil {
		t.Fatalf("Engine start failed: %v", err)
	}

	if !DefaultEngine.IsRunning() {
		t.Errorf("Engine should report running")
	}

	// Allow worker thread to run for 2 seconds to authenticate with Singapore node
	time.Sleep(2 * time.Second)

	DefaultEngine.Stop()

	if DefaultEngine.IsRunning() {
		t.Errorf("Engine should report stopped after Stop()")
	}
	t.Logf("Engine lifecycle test passed cleanly!")
}
