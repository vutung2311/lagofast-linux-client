package api

import (
	"os"
	"testing"
	"time"
)

// Tests that reach LagoFast's production API or relays only run with
// LAGOFAST_LIVE_TESTS=1, so a plain `go test ./...` stays offline.
func requireLive(t *testing.T) {
	t.Helper()
	if os.Getenv("LAGOFAST_LIVE_TESTS") != "1" {
		t.Skip("live LagoFast test; set LAGOFAST_LIVE_TESTS=1 to run")
	}
}

// liveAuthClient returns a client using the caller's own session from
// LAGOFAST_TEST_TOKEN / LAGOFAST_TEST_UID; no credentials live in the repo.
func liveAuthClient(t *testing.T) *Client {
	t.Helper()
	requireLive(t)
	token, uid := os.Getenv("LAGOFAST_TEST_TOKEN"), os.Getenv("LAGOFAST_TEST_UID")
	if token == "" || uid == "" {
		t.Skip("set LAGOFAST_TEST_TOKEN and LAGOFAST_TEST_UID to run")
	}
	client := NewClient("")
	client.SetToken(token, uid)
	return client
}

func TestClient_GetGameList(t *testing.T) {
	requireLive(t)
	client := NewClient("")
	games, err := client.GetGameList("warzone")
	if err != nil {
		t.Fatalf("GetGameList failed: %v", err)
	}

	if len(games) == 0 {
		t.Errorf("Expected at least 1 game for query 'warzone', got 0")
	}

	foundWarzone := false
	for _, g := range games {
		if g.GameID == 13975 {
			foundWarzone = true
			t.Logf("Found target game: %s (ID: %d, Package: %s)", g.GameName, g.GameID, g.Package)
			break
		}
	}

	if !foundWarzone {
		t.Logf("Warzone 13975 not found directly by ID, but retrieved %d games", len(games))
	}
}

func TestClient_GoogleLogin_RejectionOnInvalidToken(t *testing.T) {
	requireLive(t)
	client := NewClient("")
	_, err := client.LoginWithGoogle("invalid_mock_jwt_token")
	if err != nil {
		t.Logf("Correctly received rejection for invalid token: %v", err)
		return
	}
	t.Errorf("Expected error with invalid Google token, but got success")
}

func TestPingNode_Live(t *testing.T) {
	requireLive(t)
	rtt, err := PingNode("8.215.50.23", 9993, 1500*time.Millisecond)
	if err != nil {
		t.Logf("Ping live node skipped or timed out: %v", err)
		return
	}
	t.Logf("Successfully probed live node (RTT: %v)", rtt)
}

func TestDecryptAcctPassword(t *testing.T) {
	// Synthetic vector: AES-128-ECB, key = md5hex(uid)[:16], zero padding,
	// produced by an independent encrypt implementation.
	uid := "10000000000000000000000000000001"
	encHex := "aa2d7062f644cdfbc51833c77ccba2e0"
	expected := "example-pass"

	decrypted, err := DecryptAcctPassword(uid, encHex)
	if err != nil {
		t.Fatalf("DecryptAcctPassword failed: %v", err)
	}
	if decrypted != expected {
		t.Fatalf("Expected decrypted password %q, got %q", expected, decrypted)
	}
}

func TestHashPassword(t *testing.T) {
	hashed := HashPassword("test_password_123")
	expected := "394993518c8c06d577150f228d617a75"
	if hashed != expected {
		t.Errorf("Expected %s, got %s", expected, hashed)
	}
}

func TestSelectOptimalNode(t *testing.T) {
	client := liveAuthClient(t)
	node, rtt, err := client.SelectOptimalNode(54758)
	if err != nil {
		t.Fatalf("SelectOptimalNode failed: %v", err)
	}
	t.Logf("Selected node: %s (%s:%d), RTT: %v, GroupID: %d", node.NodeName, node.NodeIP, node.Port, rtt, node.GroupID)
}

func TestGetGameRoutingSubnetsDynamic(t *testing.T) {
	client := liveAuthClient(t)

	subnets, err := client.GetGameRoutingSubnets(54758, 45983)
	if err != nil {
		t.Fatalf("GetGameRoutingSubnets failed: %v", err)
	}
	t.Logf("Discovered %d subnets: %v", len(subnets), subnets)
}
