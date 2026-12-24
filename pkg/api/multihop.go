package api

import (
	"bytes"
	"crypto/aes"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Multi-hop routing, reverse-engineered from the Android SDK
// (QyMultiLinkHop / QyUnifiedProcessStrategy):
//
//  1. GET  /api/accelerate_bff/v1/multi_hop_all_node   -> encrypted list of hop entry candidates
//  2. the client measures its own delay to each candidate
//  3. POST /api/accelerate_bff/v2/multi_hop_shortest_path with the encrypted delays
//     -> encrypted ranked paths (area_nodes) plus an independent second set
//     (replicas_area_nodes) used for a parallel link
//  4. the best paths become top-level "multiLink" entries in the QyProxy start config.
//
// Payloads use the SDK's shared key (QyAccConfig.commonAesDesKey): AES-128-ECB,
// key = first 16 hex chars of md5(sdkKey), zero padding, hex encoding.
const sdkCommonKey = "43571366E30F489F"

func sdkAESKey() []byte {
	sum := md5.Sum([]byte(sdkCommonKey))
	return []byte(hex.EncodeToString(sum[:])[:16])
}

// EncryptSDK encrypts plaintext the way the SDK does for crypto_delay_info.
func EncryptSDK(plain []byte) string {
	block, _ := aes.NewCipher(sdkAESKey())
	buf := append([]byte(nil), plain...)
	if r := len(buf) % aes.BlockSize; r != 0 {
		buf = append(buf, make([]byte, aes.BlockSize-r)...)
	}
	out := make([]byte, len(buf))
	for i := 0; i < len(buf); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], buf[i:i+aes.BlockSize])
	}
	return strings.ToUpper(hex.EncodeToString(out))
}

// DecryptSDK reverses EncryptSDK, stripping zero/PKCS padding.
func DecryptSDK(hexStr string) ([]byte, error) {
	ct, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil {
		return nil, fmt.Errorf("invalid hex payload: %w", err)
	}
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("payload length %d is not a multiple of %d", len(ct), aes.BlockSize)
	}
	block, _ := aes.NewCipher(sdkAESKey())
	pt := make([]byte, len(ct))
	for i := 0; i < len(ct); i += aes.BlockSize {
		block.Decrypt(pt[i:i+aes.BlockSize], ct[i:i+aes.BlockSize])
	}
	// The SDK strips non-printable bytes after decrypting; padding bytes are
	// either NUL (zero padding) or 0x01-0x10 (PKCS#5), all non-printable.
	pt = bytes.TrimRightFunc(pt, func(r rune) bool { return r < 0x20 })
	return pt, nil
}

// HopCandidate is a possible first hop returned by multi_hop_all_node.
type HopCandidate struct {
	Type       int    `json:"type"`
	IP         string `json:"ip"`
	UdpingPort []int  `json:"udping_port"`
}

// HopDelay is one measured delay sent back to the server.
type HopDelay struct {
	IP    string  `json:"ip"`
	Delay float64 `json:"delay"`
}

// HopPathEntry is one hop of a multi-hop path.
type HopPathEntry struct {
	IP            string `json:"ip"`
	TCPPort       []int  `json:"tcp_port"`
	UDPPort       []int  `json:"udp_port"`
	ForceProtocol string `json:"force_protocol"`
}

// MultiHopNode is one ranked path from multi_hop_shortest_path.
type MultiHopNode struct {
	ID          int            `json:"id"`
	PublicIP    string         `json:"publicip"`
	Delay       float64        `json:"delay"`
	Des         []float64      `json:"des"`
	Path        []HopPathEntry `json:"path"`
	IsMultilink bool           `json:"is_multilink_node"`
	LinkStart   string         `json:"link_start_name"`
	LinkEnd     string         `json:"link_end_name"`
}

type multiHopArea struct {
	Area  string         `json:"area"`
	Nodes []MultiHopNode `json:"nodes"`
}

// GetMultiHopCandidates fetches and decrypts the hop entry candidates for a game zone.
func (c *Client) GetMultiHopCandidates(gameID, zoneID int) ([]HopCandidate, error) {
	q := url.Values{}
	q.Set("version", "2.2.0.0")
	q.Set("client_type", "20")
	q.Set("crypto_method", "AES-ECB")
	q.Set("game_id", fmt.Sprintf("%d", gameID))
	q.Set("zone_id", fmt.Sprintf("%d", zoneID))

	respBytes, err := c.doRequest(http.MethodGet, "/api/accelerate_bff/v1/multi_hop_all_node", q, nil)
	if err != nil {
		return nil, fmt.Errorf("multi_hop_all_node: %w", err)
	}
	var resp struct {
		NodeList string `json:"node_list"`
	}
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return nil, fmt.Errorf("parse multi_hop_all_node: %w", err)
	}
	if resp.NodeList == "" {
		return nil, errors.New("multi_hop_all_node returned no node_list")
	}
	plain, err := DecryptSDK(resp.NodeList)
	if err != nil {
		return nil, err
	}
	var cands []HopCandidate
	if err := json.Unmarshal(plain, &cands); err != nil {
		return nil, fmt.Errorf("parse decrypted hop candidates: %w", err)
	}
	return cands, nil
}

// GetShortestPaths submits measured delays and returns the ranked main paths
// and the independent replica paths (for a parallel second link), each sorted
// by server-estimated delay to the game server.
func (c *Client) GetShortestPaths(gameID, zoneID int, delays []HopDelay) (main, replicas []MultiHopNode, err error) {
	if len(delays) == 0 {
		return nil, nil, errors.New("no hop delays to submit")
	}
	plain, err := json.Marshal(delays)
	if err != nil {
		return nil, nil, err
	}
	// Large: must go in a POST body (a GET query hits nginx 414).
	body := map[string]string{
		"game_id":           fmt.Sprintf("%d", gameID),
		"zone_id":           fmt.Sprintf("%d", zoneID),
		"crypto_method":     "AES-ECB",
		"crypto_delay_info": EncryptSDK(plain),
	}
	respBytes, err := c.doRequest(http.MethodPost, "/api/accelerate_bff/v2/multi_hop_shortest_path", nil, body)
	if err != nil {
		return nil, nil, fmt.Errorf("multi_hop_shortest_path: %w", err)
	}
	var resp struct {
		AreaNodes         string `json:"area_nodes"`
		ReplicasAreaNodes string `json:"replicas_area_nodes"`
	}
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return nil, nil, fmt.Errorf("parse multi_hop_shortest_path: %w", err)
	}
	if main, err = decodeAreaNodes(resp.AreaNodes); err != nil {
		return nil, nil, fmt.Errorf("area_nodes: %w", err)
	}
	replicas, _ = decodeAreaNodes(resp.ReplicasAreaNodes) // optional
	return main, replicas, nil
}

// hopPenaltyMs applies a small tie-breaker favoring fewer hops when two paths
// have nearly identical measured delay, without distorting truly faster multi-hop routes.
const hopPenaltyMs = 0.5

func effectivePathDelay(n MultiHopNode) float64 {
	extraHops := len(n.Path) - 1
	if extraHops < 0 {
		extraHops = 0
	}
	return n.Delay + hopPenaltyMs*float64(extraHops)
}

func decodeAreaNodes(enc string) ([]MultiHopNode, error) {
	if enc == "" {
		return nil, errors.New("empty")
	}
	plain, err := DecryptSDK(enc)
	if err != nil {
		return nil, err
	}
	var areas []multiHopArea
	if err := json.Unmarshal(plain, &areas); err != nil {
		return nil, err
	}
	var nodes []MultiHopNode
	for _, a := range areas {
		nodes = append(nodes, a.Nodes...)
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		return effectivePathDelay(nodes[i]) < effectivePathDelay(nodes[j])
	})
	return nodes, nil
}

// BuildMultiLink converts a ranked path into a QyProxy "multiLink" entry,
// mirroring QyUnifiedProcessStrategy.multiLinkHopZoneNodesAssembleLogic:
// server = entry IP, port = entry's first TCP port, and path = the entry hop
// (proc "tcp") followed by the remaining hops in order.
func BuildMultiLink(n MultiHopNode) (map[string]interface{}, error) {
	var entry *HopPathEntry
	for i := range n.Path {
		if n.Path[i].IP == n.PublicIP {
			entry = &n.Path[i]
			break
		}
	}
	if entry == nil || entry.IP == "" {
		return nil, fmt.Errorf("path %d has no hop matching entry %s", n.ID, n.PublicIP)
	}
	if len(entry.TCPPort) == 0 {
		return nil, fmt.Errorf("path %d entry %s has no tcp_port", n.ID, n.PublicIP)
	}

	hop := func(p HopPathEntry, proc string) map[string]interface{} {
		m := map[string]interface{}{
			"ip":       p.IP,
			"tcp_port": nonNilInts(p.TCPPort),
			"udp_port": nonNilInts(p.UDPPort),
		}
		if proc != "" {
			m["proc"] = proc
		}
		return m
	}
	path := []interface{}{hop(*entry, "tcp")}
	for _, p := range n.Path {
		if p.IP != n.PublicIP {
			path = append(path, hop(p, p.ForceProtocol))
		}
	}
	return map[string]interface{}{
		"server": n.PublicIP,
		"port":   entry.TCPPort[0],
		"delay":  int(n.Delay),
		"path":   path,
	}, nil
}

func nonNilInts(v []int) []int {
	if v == nil {
		return []int{}
	}
	return v
}

// PublicHopIPs returns the distinct public (routable) hop addresses of the
// given paths. Private addresses are inside the provider's backbone and are
// never reached directly by this host.
func PublicHopIPs(nodes ...MultiHopNode) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range nodes {
		for _, p := range n.Path {
			ip := net.ParseIP(p.IP)
			if ip == nil || ip.To4() == nil || ip.IsPrivate() || ip.IsLoopback() || seen[p.IP] {
				continue
			}
			seen[p.IP] = true
			out = append(out, p.IP)
		}
	}
	return out
}

// maxBackupDeltaMs caps how much slower a backup link may be relative to the
// primary link before we skip it rather than risking failover latency spikes.
const maxBackupDeltaMs = 35.0

var tcpHandshakeProbeFn = probeEntryTCPHandshake

func probeEntryTCPHandshake(ip string, port int, timeout time.Duration) (float64, bool) {
	if ip == "" || port <= 0 {
		return 0, false
	}
	if timeout <= 0 {
		timeout = 350 * time.Millisecond
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort(ip, strconv.Itoa(port)), timeout)
	if err != nil {
		return 0, false
	}
	rtt := durationMs(time.Since(start))
	_ = conn.Close()
	return rtt, true
}

func entryTCPPort(n MultiHopNode) int {
	for i := range n.Path {
		if n.Path[i].IP == n.PublicIP && len(n.Path[i].TCPPort) > 0 {
			return n.Path[i].TCPPort[0]
		}
	}
	return 0
}

// verifyPathsTCP probes entry TCP handshake RTT for the top candidate paths
// and penalizes relays whose TCP path is congested relative to their ICMP/UDP
// entry delay or unreachable over TCP.
func verifyPathsTCP(main, replicas []MultiHopNode, delays []HopDelay) ([]MultiHopNode, []MultiHopNode) {
	const (
		maxMainInspect    = 5
		maxReplicaInspect = 3
		maxUniqueProbe    = 6
		tcpProbeTimeout   = 350 * time.Millisecond
		tcpFailPenaltyMs  = 100.0
	)
	entryDelay := make(map[string]float64, len(delays))
	for _, d := range delays {
		entryDelay[d.IP] = d.Delay
	}

	type target struct {
		ip   string
		port int
	}
	seen := make(map[string]bool, maxUniqueProbe)
	targets := make([]target, 0, maxUniqueProbe)
	addFrom := func(nodes []MultiHopNode, limit int) {
		for i := 0; i < len(nodes) && i < limit && len(targets) < maxUniqueProbe; i++ {
			ip := nodes[i].PublicIP
			if ip == "" || seen[ip] {
				continue
			}
			port := entryTCPPort(nodes[i])
			if port <= 0 {
				continue
			}
			seen[ip] = true
			targets = append(targets, target{ip: ip, port: port})
		}
	}
	addFrom(main, maxMainInspect)
	addFrom(replicas, maxReplicaInspect)
	if len(targets) == 0 {
		return main, replicas
	}

	type tcpResult struct {
		ip  string
		ms  float64
		ok  bool
	}
	resCh := make(chan tcpResult, len(targets))
	var wg sync.WaitGroup
	for _, tgt := range targets {
		wg.Add(1)
		go func(t target) {
			defer wg.Done()
			ms, ok := tcpHandshakeProbeFn(t.ip, t.port, tcpProbeTimeout)
			resCh <- tcpResult{ip: t.ip, ms: ms, ok: ok}
		}(tgt)
	}
	wg.Wait()
	close(resCh)

	results := make(map[string]tcpResult, len(targets))
	for r := range resCh {
		results[r.ip] = r
	}

	adjust := func(nodes []MultiHopNode) []MultiHopNode {
		if len(nodes) == 0 {
			return nodes
		}
		out := append([]MultiHopNode(nil), nodes...)
		for i := range out {
			r, probed := results[out[i].PublicIP]
			if !probed {
				continue
			}
			if !r.ok {
				out[i].Delay = roundTenth(out[i].Delay + tcpFailPenaltyMs)
			} else if base, hasBase := entryDelay[out[i].PublicIP]; hasBase && r.ms > base {
				out[i].Delay = roundTenth(out[i].Delay + (r.ms - base))
			}
		}
		sort.SliceStable(out, func(i, j int) bool {
			return effectivePathDelay(out[i]) < effectivePathDelay(out[j])
		})
		return out
	}

	return adjust(main), adjust(replicas)
}

// pathsSharePublicHop reports whether two multi-hop paths share any public
// entry, intermediate, or exit hop IP (which causes shared-session collisions
// inside libproxy.so when both links are active).
func pathsSharePublicHop(a, b MultiHopNode) bool {
	seen := make(map[string]bool)
	if a.PublicIP != "" {
		seen[a.PublicIP] = true
	}
	for _, ip := range PublicHopIPs(a) {
		seen[ip] = true
	}
	if b.PublicIP != "" && seen[b.PublicIP] {
		return true
	}
	for _, ip := range PublicHopIPs(b) {
		if seen[ip] {
			return true
		}
	}
	return false
}

// PickLinks chooses the main path and, when available, a backup path within
// maxBackupDeltaMs. It prefers a fully public-hop-disjoint candidate first, and
// falls back to the lowest-latency distinct-entry candidate (safe in pure-Go
// MultiLinkPool where each link uses an independent ConnectID).
func PickLinks(main, replicas []MultiHopNode) []MultiHopNode {
	return PickTopLinks(main, replicas, 2)
}

// hopChainKey uniquely identifies a multi-hop route by its entry IP and full
// sequence of hop IPs so distinct downstream chains sharing an entry POP are
// not discarded before E2E grading.
func hopChainKey(n MultiHopNode) string {
	if len(n.Path) == 0 {
		return n.PublicIP
	}
	var b strings.Builder
	b.WriteString(n.PublicIP)
	b.WriteByte('|')
	for i, p := range n.Path {
		if i > 0 {
			b.WriteString("->")
		}
		b.WriteString(p.IP)
	}
	return b.String()
}

// PickTopLinks chooses the primary path plus up to maxLinks-1 additional
// distinct hop-chain paths within maxBackupDeltaMs of the primary's effective
// delay. Candidates are deduplicated by full hop chain rather than entry IP so
// shorter alternative chains sharing the primary entry POP can be E2E-graded
// alongside diverse entries (when maxLinks > 2).
func PickTopLinks(main, replicas []MultiHopNode, maxLinks int) []MultiHopNode {
	if len(main) == 0 {
		return nil
	}
	if maxLinks <= 0 {
		maxLinks = 4
	}
	primary := main[0]
	primaryEff := effectivePathDelay(primary)
	picked := []MultiHopNode{primary}
	if maxLinks == 1 {
		return picked
	}

	seenPath := map[string]bool{hopChainKey(primary): true}
	seenDisjointEntry := map[string]bool{primary.PublicIP: true}
	seenDistinctEntry := map[string]bool{primary.PublicIP: true}

	// Check replicas before main[1:] so ties break in favor of replica diversity.
	type scoredCand struct {
		node MultiHopNode
		eff  float64
		seq  int
	}
	var shorterSameEntry, djScored, dsScored, sameEntryOther []scoredCand
	seq := 0
	for _, cand := range append(append([]MultiHopNode(nil), replicas...), main[1:]...) {
		if cand.PublicIP == "" {
			continue
		}
		key := hopChainKey(cand)
		if seenPath[key] {
			continue
		}
		eff := effectivePathDelay(cand)
		if eff > primaryEff+maxBackupDeltaMs {
			continue
		}
		seenPath[key] = true
		sc := scoredCand{node: cand, eff: eff, seq: seq}
		seq++

		if cand.PublicIP == primary.PublicIP {
			if len(cand.Path) > 0 && len(cand.Path) < len(primary.Path) {
				shorterSameEntry = append(shorterSameEntry, sc)
			} else {
				sameEntryOther = append(sameEntryOther, sc)
			}
			continue
		}
		if !pathsSharePublicHop(primary, cand) {
			if !seenDisjointEntry[cand.PublicIP] {
				seenDisjointEntry[cand.PublicIP] = true
				djScored = append(djScored, sc)
			}
		} else if !seenDistinctEntry[cand.PublicIP] {
			seenDistinctEntry[cand.PublicIP] = true
			dsScored = append(dsScored, sc)
		}
	}

	sort.SliceStable(shorterSameEntry, func(i, j int) bool {
		if shorterSameEntry[i].eff != shorterSameEntry[j].eff {
			return shorterSameEntry[i].eff < shorterSameEntry[j].eff
		}
		return len(shorterSameEntry[i].node.Path) < len(shorterSameEntry[j].node.Path)
	})
	sortByEffSeq := func(list []scoredCand) {
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].eff != list[j].eff {
				return list[i].eff < list[j].eff
			}
			return list[i].seq < list[j].seq
		})
	}
	sortByEffSeq(djScored)
	sortByEffSeq(dsScored)
	sortByEffSeq(sameEntryOther)

	appendList := func(list []scoredCand) {
		for _, sc := range list {
			if len(picked) >= maxLinks {
				return
			}
			picked = append(picked, sc.node)
		}
	}

	if maxLinks > 2 && len(shorterSameEntry) > 0 {
		picked = append(picked, shorterSameEntry[0].node)
		shorterSameEntry = shorterSameEntry[1:]
	}
	appendList(djScored)
	appendList(dsScored)
	appendList(shorterSameEntry)
	appendList(sameEntryOther)
	return picked
}

// MultiHopPlan is the result of the full multi-hop selection for one connect.
type MultiHopPlan struct {
	Links     []map[string]interface{} // top-level "multiLink" entries
	Chosen    []MultiHopNode           // the paths behind Links, best first
	BypassIPs []string                 // public hop IPs that must bypass the tunnel
	Measured  int                      // candidates that answered ICMP
}

// PlanMultiHop runs candidates -> ICMP delays -> shortest paths -> up to 4 links.
// It needs no tunnel and is safe to run while other connect work proceeds.
func (c *Client) PlanMultiHop(gameID, zoneID int) (*MultiHopPlan, error) {
	return c.PlanMultiHopLinks(gameID, zoneID, 4)
}

// PlanMultiHopLinks runs candidates -> ICMP delays -> shortest paths -> at most maxLinks links.
func (c *Client) PlanMultiHopLinks(gameID, zoneID, maxLinks int) (*MultiHopPlan, error) {
	if maxLinks <= 0 {
		maxLinks = 4
	}
	cands, err := c.GetMultiHopCandidates(gameID, zoneID)
	if err != nil {
		return nil, err
	}
	delays := MeasureHopDelaysStable(cands, 80, 500*time.Millisecond, 80)
	if len(delays) == 0 {
		return nil, fmt.Errorf("none of %d hop candidates answered ICMP", len(cands))
	}
	main, replicas, err := c.GetShortestPaths(gameID, zoneID, delays)
	if err != nil {
		return nil, err
	}
	main, replicas = verifyPathsTCP(main, replicas, delays)
	chosen := PickTopLinks(main, replicas, maxLinks)
	plan := &MultiHopPlan{Measured: len(delays)}
	for _, n := range chosen {
		link, err := BuildMultiLink(n)
		if err != nil {
			continue
		}
		// Mirror QyUnifiedProcessStrategy: the second (replica) multiLink entry
		// is marked "network": "backup". Without it, libproxy treats both links
		// as simultaneous primaries and races every TCP flow across both,
		// triggering "hop tunnel tcp async send message failed, share session is released".
		if len(plan.Links) > 0 {
			link["network"] = "backup"
		}
		plan.Links = append(plan.Links, link)
		plan.Chosen = append(plan.Chosen, n)
	}
	if len(plan.Links) == 0 {
		return nil, fmt.Errorf("server returned %d paths but none were usable", len(main))
	}
	plan.BypassIPs = PublicHopIPs(plan.Chosen...)
	return plan, nil
}
