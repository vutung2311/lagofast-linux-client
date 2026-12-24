package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// First three AES blocks of a real multi_hop_all_node payload.
const kaCiphertext = "bd90499686119cab32e2e2a5ebe6a4365b7aa1c665882524e96c5bf7f5bc260b6c6d1d9e4242e94a9f37c59ebdf1f2ac"
const kaPlaintext = `[{"type": 1, "ip": "216.133.159.134", "udping_po`

func TestDecryptSDKKnownAnswer(t *testing.T) {
	got, err := DecryptSDK(kaCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != kaPlaintext {
		t.Fatalf("got %q, want %q", got, kaPlaintext)
	}
}

func TestEncryptSDKMatchesServerFormat(t *testing.T) {
	// Encrypting the known plaintext must reproduce the server's bytes
	// (uppercase hex, as the SDK emits).
	if got := EncryptSDK([]byte(kaPlaintext)); got != strings.ToUpper(kaCiphertext) {
		t.Fatalf("got %s, want %s", got, strings.ToUpper(kaCiphertext))
	}
	// Non-block-aligned input round-trips through zero padding.
	in := []byte(`[{"ip":"1.2.3.4","delay":7.5}]`)
	out, err := DecryptSDK(EncryptSDK(in))
	if err != nil || string(out) != string(in) {
		t.Fatalf("round trip: %q, %v", out, err)
	}
}

func samplePath() MultiHopNode {
	return MultiHopNode{
		ID: 3934, PublicIP: "216.133.159.134", Delay: 29.7, Des: []float64{8, 19.4, 1.2, 1.1},
		Path: []HopPathEntry{
			{IP: "216.133.159.134", TCPPort: []int{22565, 1871}, UDPPort: []int{3485}},
			{IP: "45.76.144.152", TCPPort: []int{1429}, UDPPort: nil, ForceProtocol: "udp"},
			{IP: "192.168.104.85", TCPPort: []int{10177}},
		},
	}
}

func TestBuildMultiLinkMatchesSDKShape(t *testing.T) {
	got, err := BuildMultiLink(samplePath())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got)
	want := `{"delay":29,"path":[` +
		`{"ip":"216.133.159.134","proc":"tcp","tcp_port":[22565,1871],"udp_port":[3485]},` +
		`{"ip":"45.76.144.152","proc":"udp","tcp_port":[1429],"udp_port":[]},` +
		`{"ip":"192.168.104.85","tcp_port":[10177],"udp_port":[]}],` +
		`"port":22565,"server":"216.133.159.134"}`
	if string(b) != want {
		t.Fatalf("multiLink entry mismatch:\n got  %s\n want %s", b, want)
	}
}

func TestBuildMultiLinkRejectsPathWithoutEntry(t *testing.T) {
	n := samplePath()
	n.PublicIP = "9.9.9.9"
	if _, err := BuildMultiLink(n); err == nil {
		t.Fatal("expected error when no hop matches the entry IP")
	}
}

func TestPublicHopIPsSkipsPrivate(t *testing.T) {
	got := PublicHopIPs(samplePath(), samplePath())
	want := []string{"216.133.159.134", "45.76.144.152"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestPickLinksUsesDistinctEntries(t *testing.T) {
	a := MultiHopNode{PublicIP: "1.1.1.1", Delay: 29}
	b := MultiHopNode{PublicIP: "2.2.2.2", Delay: 30}
	// The replica set repeats the best entry first; the second link must differ.
	got := PickLinks([]MultiHopNode{a, b}, []MultiHopNode{a, b})
	if len(got) != 2 || got[0].PublicIP != "1.1.1.1" || got[1].PublicIP != "2.2.2.2" {
		t.Fatalf("got %+v", got)
	}
	if got := PickLinks([]MultiHopNode{a}, nil); len(got) != 1 {
		t.Fatalf("single path should yield one link, got %d", len(got))
	}
}

func TestPickLinksPrefersFasterMainOverSlowerReplica(t *testing.T) {
	primary := MultiHopNode{PublicIP: "1.1.1.1", Delay: 30}
	fastMain := MultiHopNode{PublicIP: "2.2.2.2", Delay: 32}
	slowReplica := MultiHopNode{PublicIP: "3.3.3.3", Delay: 43}
	got := PickLinks([]MultiHopNode{primary, fastMain}, []MultiHopNode{slowReplica})
	if len(got) != 2 || got[1].PublicIP != "2.2.2.2" {
		t.Fatalf("expected faster main[1] (32ms) over slower replica (43ms), got %+v", got)
	}
}

func TestPickLinksTieBreaksToReplica(t *testing.T) {
	primary := MultiHopNode{PublicIP: "1.1.1.1", Delay: 30}
	mainAlt := MultiHopNode{PublicIP: "2.2.2.2", Delay: 32}
	repAlt := MultiHopNode{PublicIP: "3.3.3.3", Delay: 32}
	got := PickLinks([]MultiHopNode{primary, mainAlt}, []MultiHopNode{repAlt})
	if len(got) != 2 || got[1].PublicIP != "3.3.3.3" {
		t.Fatalf("expected tie to prefer replica entry 3.3.3.3, got %+v", got)
	}
}

func TestPickLinksDropsSlowBackup(t *testing.T) {
	primary := MultiHopNode{PublicIP: "1.1.1.1", Delay: 30}
	withinCap := MultiHopNode{PublicIP: "2.2.2.2", Delay: 60} // +30ms <= 35ms cap
	got := PickLinks([]MultiHopNode{primary}, []MultiHopNode{withinCap})
	if len(got) != 2 || got[1].PublicIP != "2.2.2.2" {
		t.Fatalf("expected backup within 35ms cap (+30ms) to be kept, got %+v", got)
	}
	tooSlow := MultiHopNode{PublicIP: "3.3.3.3", Delay: 70} // +40ms > 35ms cap
	got = PickLinks([]MultiHopNode{primary}, []MultiHopNode{tooSlow})
	if len(got) != 1 || got[0].PublicIP != "1.1.1.1" {
		t.Fatalf("expected slow backup (+40ms) to be omitted, got %+v", got)
	}
}

func TestVerifyPathsTCPDemotesCongestedAndUnreachable(t *testing.T) {
	orig := tcpHandshakeProbeFn
	defer func() { tcpHandshakeProbeFn = orig }()

	tcpHandshakeProbeFn = func(ip string, port int, timeout time.Duration) (float64, bool) {
		switch ip {
		case "1.1.1.1":
			return 49.0, true // congested (+20ms over 29ms ICMP)
		case "2.2.2.2":
			return 30.2, true // clean (+0.2ms over 30ms ICMP)
		case "3.3.3.3":
			return 0, false // TCP unreachable
		default:
			return 0, false
		}
	}

	main := []MultiHopNode{
		{ID: 3, PublicIP: "3.3.3.3", Delay: 32.0, Path: []HopPathEntry{{IP: "3.3.3.3", TCPPort: []int{2000}}}},
		{ID: 1, PublicIP: "1.1.1.1", Delay: 33.4, Path: []HopPathEntry{{IP: "1.1.1.1", TCPPort: []int{2000}}}},
		{ID: 2, PublicIP: "2.2.2.2", Delay: 34.0, Path: []HopPathEntry{{IP: "2.2.2.2", TCPPort: []int{2000}}}},
	}
	delays := []HopDelay{
		{IP: "1.1.1.1", Delay: 29.0},
		{IP: "2.2.2.2", Delay: 30.0},
		{IP: "3.3.3.3", Delay: 28.0},
	}

	gotMain, _ := verifyPathsTCP(main, nil, delays)
	if len(gotMain) != 3 || gotMain[0].PublicIP != "2.2.2.2" || gotMain[1].PublicIP != "1.1.1.1" || gotMain[2].PublicIP != "3.3.3.3" {
		t.Fatalf("expected order [2.2.2.2, 1.1.1.1, 3.3.3.3], got %+v", gotMain)
	}
}

func TestPickLinksSkipsSharedExitOrIntermediateHop(t *testing.T) {
	primary := MultiHopNode{
		PublicIP: "43.134.237.135",
		Delay:    34.4,
		Path:     []HopPathEntry{{IP: "43.134.237.135"}},
	}
	collidingBackup := MultiHopNode{
		PublicIP: "43.159.57.137",
		Delay:    35.2,
		Path: []HopPathEntry{
			{IP: "43.159.57.137"},
			{IP: "192.168.104.155"},
			{IP: "192.168.104.17"},
			{IP: "43.134.237.135"}, // shares primary's exit IP
		},
	}
	disjointBackup := MultiHopNode{
		PublicIP: "43.156.239.188",
		Delay:    38.0,
		Path:     []HopPathEntry{{IP: "43.156.239.188"}},
	}

	got := PickLinks([]MultiHopNode{primary, disjointBackup}, []MultiHopNode{collidingBackup})
	if len(got) != 2 || got[0].PublicIP != "43.134.237.135" || got[1].PublicIP != "43.156.239.188" {
		t.Fatalf("expected disjoint backup 43.156.239.188 (skipping colliding 43.159.57.137), got %+v", got)
	}

	gotFallback := PickLinks([]MultiHopNode{primary}, []MultiHopNode{collidingBackup})
	if len(gotFallback) != 2 || gotFallback[0].PublicIP != "43.134.237.135" || gotFallback[1].PublicIP != "43.159.57.137" {
		t.Fatalf("expected distinct-entry backup 43.159.57.137 when no disjoint backup exists, got %+v", gotFallback)
	}
}

func TestShortestPathsRequestAndDecode(t *testing.T) {
	areas := `[{"area":"sg","nodes":[` +
		`{"id":2,"publicip":"2.2.2.2","delay":31.0,"path":[{"ip":"2.2.2.2","tcp_port":[1]}]},` +
		`{"id":1,"publicip":"1.1.1.1","delay":29.7,"path":[{"ip":"1.1.1.1","tcp_port":[1]}]}]}]`
	var gotBody map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/accelerate_bff/v2/multi_hop_shortest_path" {
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, 400)
			return
		}
		json.NewDecoder(r.Body).Decode(&gotBody)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status": 0, "area_nodes": EncryptSDK([]byte(areas)), "replicas_area_nodes": EncryptSDK([]byte(areas)),
		})
	}))
	defer srv.Close()

	c := NewClient(srv.URL)
	main, replicas, err := c.GetShortestPaths(54758, 45983, []HopDelay{{IP: "1.1.1.1", Delay: 8}})
	if err != nil {
		t.Fatal(err)
	}
	if len(main) != 2 || main[0].ID != 1 || len(replicas) != 2 {
		t.Fatalf("expected 2 paths sorted by delay, got main=%+v replicas=%d", main, len(replicas))
	}
	sent, err := DecryptSDK(gotBody["crypto_delay_info"])
	if err != nil || string(sent) != `[{"ip":"1.1.1.1","delay":8}]` {
		t.Fatalf("crypto_delay_info decrypts to %q (%v)", sent, err)
	}
	if gotBody["game_id"] != "54758" || gotBody["zone_id"] != "45983" || gotBody["crypto_method"] != "AES-ECB" {
		t.Fatalf("unexpected body fields: %v", gotBody)
	}
}

func TestDecodeAreaNodesPrefersFewerHopsWhenClose(t *testing.T) {
	areas := `[{"area":"sg","nodes":[` +
		`{"id":4,"publicip":"4.4.4.4","delay":30.0,"path":[{"ip":"4.4.4.4","tcp_port":[1]},{"ip":"10.0.0.1","tcp_port":[1]},{"ip":"10.0.0.2","tcp_port":[1]},{"ip":"10.0.0.3","tcp_port":[1]}]},` +
		`{"id":1,"publicip":"1.1.1.1","delay":31.0,"path":[{"ip":"1.1.1.1","tcp_port":[1]}]}]}]`
	nodes, err := decodeAreaNodes(EncryptSDK([]byte(areas)))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 || nodes[0].ID != 1 {
		t.Fatalf("expected 1-hop 31.0ms to beat 4-hop 30.0ms, got order: %+v", nodes)
	}
}

func TestDecodeAreaNodesHopTieBreakerDoesNotDistortFast4Hop(t *testing.T) {
	areas := `[{"area":"sg","nodes":[` +
		`{"id":4,"publicip":"4.4.4.4","delay":28.0,"path":[{"ip":"4.4.4.4","tcp_port":[1]},{"ip":"10.0.0.1","tcp_port":[1]},{"ip":"10.0.0.2","tcp_port":[1]},{"ip":"10.0.0.3","tcp_port":[1]}]},` +
		`{"id":2,"publicip":"2.2.2.2","delay":32.0,"path":[{"ip":"2.2.2.2","tcp_port":[1]},{"ip":"10.0.0.9","tcp_port":[1]}]}]}]`
	nodes, err := decodeAreaNodes(EncryptSDK([]byte(areas)))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 || nodes[0].ID != 4 {
		t.Fatalf("expected faster 4-hop 28.0ms (29.5 eff) to beat 2-hop 32.0ms (32.5 eff), got order: %+v", nodes)
	}
}

func TestPickTopLinksReturnsUpToFourDistinctOrdered(t *testing.T) {
	p := MultiHopNode{PublicIP: "1.1.1.1", Delay: 28, Path: []HopPathEntry{{IP: "1.1.1.1"}}}
	colliding := MultiHopNode{
		PublicIP: "2.2.2.2",
		Delay:    29,
		Path:     []HopPathEntry{{IP: "2.2.2.2"}, {IP: "1.1.1.1"}},
	}
	d1 := MultiHopNode{PublicIP: "3.3.3.3", Delay: 31, Path: []HopPathEntry{{IP: "3.3.3.3"}}}
	d2 := MultiHopNode{PublicIP: "4.4.4.4", Delay: 30, Path: []HopPathEntry{{IP: "4.4.4.4"}}}
	d3 := MultiHopNode{PublicIP: "5.5.5.5", Delay: 33, Path: []HopPathEntry{{IP: "5.5.5.5"}}}
	tooSlow := MultiHopNode{PublicIP: "6.6.6.6", Delay: 70, Path: []HopPathEntry{{IP: "6.6.6.6"}}}

	got := PickTopLinks([]MultiHopNode{p, d1, d3}, []MultiHopNode{colliding, d2, d1, tooSlow}, 4)
	if len(got) != 4 {
		t.Fatalf("expected 4 links, got %d: %+v", len(got), got)
	}
	want := []string{"1.1.1.1", "4.4.4.4", "3.3.3.3", "5.5.5.5"}
	for i, ip := range want {
		if got[i].PublicIP != ip {
			t.Fatalf("index %d: got %s, want %s (full=%+v)", i, got[i].PublicIP, ip, got)
		}
	}
}

func TestPickTopLinksKeepsShorterSameEntryHopChain(t *testing.T) {
	primary := MultiHopNode{
		PublicIP: "216.133.159.134",
		Delay:    42.0,
		Path: []HopPathEntry{
			{IP: "216.133.159.134"},
			{IP: "43.156.239.188"},
			{IP: "192.168.104.28"},
			{IP: "192.168.104.67"},
			{IP: "43.153.212.130"},
		},
	}
	twoHopSameEntry := MultiHopNode{
		PublicIP: "216.133.159.134",
		Delay:    43.0,
		Path: []HopPathEntry{
			{IP: "216.133.159.134"},
			{IP: "45.76.144.152"},
		},
	}
	dupTwoHop := twoHopSameEntry
	d1 := MultiHopNode{PublicIP: "13.212.241.104", Delay: 55.0, Path: []HopPathEntry{{IP: "13.212.241.104"}}}
	d2 := MultiHopNode{PublicIP: "38.54.15.181", Delay: 60.0, Path: []HopPathEntry{{IP: "38.54.15.181"}}}
	d3 := MultiHopNode{PublicIP: "43.133.47.137", Delay: 65.0, Path: []HopPathEntry{{IP: "43.133.47.137"}}}

	got := PickTopLinks([]MultiHopNode{primary, twoHopSameEntry, d1, d2, d3}, []MultiHopNode{dupTwoHop}, 4)
	if len(got) != 4 {
		t.Fatalf("expected 4 links, got %d: %+v", len(got), got)
	}
	if len(got[0].Path) != 5 || got[0].PublicIP != "216.133.159.134" {
		t.Fatalf("index 0 should be 5-hop primary, got %+v", got[0])
	}
	if len(got[1].Path) != 2 || got[1].PublicIP != "216.133.159.134" {
		t.Fatalf("index 1 should be shorter 2-hop chain on same entry, got %+v", got[1])
	}
	if got[2].PublicIP != "13.212.241.104" || got[3].PublicIP != "38.54.15.181" {
		t.Fatalf("expected disjoint backups at indices 2-3, got %s and %s", got[2].PublicIP, got[3].PublicIP)
	}
}

func TestScoreHopSamplesPenalizesJitterAndLoss(t *testing.T) {
	stable, ok := scoreHopSamples([]float64{10, 10.2, 9.8, 10, 10.1, 9.9}, 6)
	if !ok {
		t.Fatal("stable node should pass")
	}
	jittery, ok := scoreHopSamples([]float64{10, 10, 10, 10, 90, 110}, 6)
	if !ok {
		t.Fatal("jittery node with 0% loss should pass with penalty")
	}
	if jittery <= stable+20 {
		t.Fatalf("expected jittery score (%.1f) >> stable score (%.1f)", jittery, stable)
	}
	if _, ok := scoreHopSamples([]float64{10, 10, 10}, 6); ok {
		t.Fatal("50% packet loss should be disqualified")
	}
}
