package goengine

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/lagofast/lagofast-vpn/pkg/qyproto"
)

// RouteGrade summarizes end-to-end RTT, tail latency, jitter, loss, and
// composite stability score for a candidate relay path.
type RouteGrade struct {
	P50Ms    float64
	P95Ms    float64
	JitterMs float64
	LossRate float64
	ScoreMs  float64
	Samples  int
}

// ScoreRouteSamples computes a stability-weighted route score from end-to-end
// probe RTT samples. Lower ScoreMs is better. Returns ok=false if there are no
// valid samples or packet loss exceeds 25%.
func ScoreRouteSamples(samples []time.Duration, totalProbes int) (RouteGrade, bool) {
	if len(samples) == 0 || totalProbes < 1 {
		return RouteGrade{}, false
	}
	lossRate := float64(totalProbes-len(samples)) / float64(totalProbes)
	if lossRate < 0 {
		lossRate = 0
	}
	if lossRate > 0.25 {
		return RouteGrade{LossRate: lossRate}, false
	}
	ms := make([]float64, len(samples))
	for i, d := range samples {
		ms[i] = float64(d.Microseconds()) / 1000.0
	}
	sort.Float64s(ms)

	p50 := ms[len(ms)/2]
	p95Idx := int(math.Ceil(0.95*float64(len(ms)))) - 1
	if p95Idx < 0 {
		p95Idx = 0
	}
	if p95Idx >= len(ms) {
		p95Idx = len(ms) - 1
	}
	p95 := ms[p95Idx]

	var jitterSum float64
	for _, v := range ms {
		diff := v - p50
		if diff < 0 {
			diff = -diff
		}
		jitterSum += diff
	}
	jitter := jitterSum / float64(len(ms))
	score := p50 + 0.75*(p95-p50) + 1.5*jitter + 150.0*lossRate
	return RouteGrade{
		P50Ms:    p50,
		P95Ms:    p95,
		JitterMs: jitter,
		LossRate: lossRate,
		ScoreMs:  score,
		Samples:  len(ms),
	}, true
}

func probeHTTPKeepAliveLoop(ctx context.Context, conn net.Conn, probeHost string, probes int) (RouteGrade, error) {
	req := []byte(fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", probeHost))
	br := bufio.NewReaderSize(conn, 2048)
	samples := make([]time.Duration, 0, probes)
	var lastErr error

	for i := 0; i < probes; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		deadline := time.Now().Add(1500 * time.Millisecond)
		if err := conn.SetDeadline(deadline); err != nil {
			lastErr = err
			break
		}
		start := time.Now()
		if _, err := conn.Write(req); err != nil {
			lastErr = err
			break
		}
		gotHeader := false
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				lastErr = err
				break
			}
			if line == "\r\n" || line == "\n" {
				gotHeader = true
				break
			}
		}
		if !gotHeader {
			break
		}
		samples = append(samples, time.Since(start))
		if tc := unwrapTCPConn(conn); tc != nil {
			SetTCPQuickAck(tc)
		}
	}

	grade, ok := ScoreRouteSamples(samples, probes)
	if !ok {
		if lastErr != nil {
			return grade, fmt.Errorf("insufficient probe samples (%d/%d): %w", len(samples), probes, lastErr)
		}
		return grade, fmt.Errorf("probe loss too high (%d/%d received)", len(samples), probes)
	}
	return grade, nil
}

func gradeLinkTCPConnect(ctx context.Context, pool *qyproto.MultiLinkPool, opt *qyproto.DataOption, probes int) (RouteGrade, error) {
	samples := make([]time.Duration, 0, probes)
	var lastErr error
	for i := 0; i < probes; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		dctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		start := time.Now()
		conn, _, _, err := pool.DialDataTCP(dctx, opt)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		samples = append(samples, time.Since(start))
		if cerr := conn.Close(); cerr != nil {
			lastErr = cerr
		}
	}
	grade, ok := ScoreRouteSamples(samples, probes)
	if !ok {
		if lastErr != nil {
			return grade, fmt.Errorf("insufficient TCP probe samples (%d/%d): %w", len(samples), probes, lastErr)
		}
		return grade, fmt.Errorf("TCP probe loss too high (%d/%d received)", len(samples), probes)
	}
	return grade, nil
}

func gradeLinkE2E(ctx context.Context, ls *qyproto.LinkSession, zoneFlag, probeHost string, probePort uint32, probes int) (RouteGrade, error) {
	if ls == nil {
		return RouteGrade{}, errors.New("nil link session")
	}
	if probes <= 0 {
		probes = 5
	}
	pool := qyproto.NewMultiLinkPool(ls)
	opt := &qyproto.DataOption{
		SrcIP:   "10.10.10.2",
		SrcPort: 45690,
		DstIP:   probeHost,
		DstPort: probePort,
		Area:    zoneFlag,
	}
	dctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	conn, _, _, err := pool.DialDataTCP(dctx, opt)
	if err != nil {
		return RouteGrade{}, fmt.Errorf("dial probe %s:%d: %w", probeHost, probePort, err)
	}
	if tc := unwrapTCPConn(conn); tc != nil {
		if nerr := tc.SetNoDelay(true); nerr != nil {
			_ = nerr
		}
		SetTCPQuickAck(tc)
	}

	if probePort == 443 {
		tlsConn := tls.Client(conn, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // probing raw IP for latency only
			ServerName:         probeHost,
			NextProtos:         []string{"http/1.1"},
		})
		hctx, hcancel := context.WithTimeout(ctx, 2*time.Second)
		herr := tlsConn.HandshakeContext(hctx)
		hcancel()
		if herr == nil {
			grade, gerr := probeHTTPKeepAliveLoop(ctx, tlsConn, probeHost, probes)
			if cerr := tlsConn.Close(); cerr != nil {
				_ = cerr
			}
			if gerr == nil {
				return grade, nil
			}
		} else if cerr := conn.Close(); cerr != nil {
			_ = cerr
		}
		// Fallback to raw TCP connect timing when TLS/HTTP keep-alive is unavailable on :443.
		return gradeLinkTCPConnect(ctx, pool, opt, probes)
	}

	defer func() {
		if cerr := conn.Close(); cerr != nil {
			_ = cerr
		}
	}()
	return probeHTTPKeepAliveLoop(ctx, conn, probeHost, probes)
}

func parseProbeAddr(addr string) (host string, port uint32, ok bool) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", 0, false
	}
	h, pStr, err := net.SplitHostPort(addr)
	if err != nil || h == "" {
		return "", 0, false
	}
	var p uint32
	if _, err := fmt.Sscanf(pStr, "%d", &p); err != nil || p == 0 {
		return "", 0, false
	}
	return h, p, true
}

// CombineRouteGrades merges the primary route grade (E2E TCP/HTTP/TLS or CPL
// heartbeat fallback) with UDP data-plane probe health. A healthy UDP data
// plane adds only its tail-latency, jitter, and loss penalties; a failed UDP
// probe incurs a flat +50ms penalty so broken-UDP relays rank below working ones.
func CombineRouteGrades(primary RouteGrade, udp RouteGrade, udpOK bool) float64 {
	if !udpOK {
		return primary.ScoreMs + 50.0
	}
	return primary.ScoreMs + 0.5*(udp.P95Ms-udp.P50Ms) + 0.5*udp.JitterMs + 150.0*udp.LossRate
}

func gradeLinkUDP(ctx context.Context, ls *qyproto.LinkSession, zoneFlag, dstIP string, probes int) (RouteGrade, error) {
	if ls == nil {
		return RouteGrade{}, errors.New("nil link session")
	}
	if probes <= 0 {
		probes = 3
	}
	if dstIP == "" {
		dstIP = "47.237.15.127"
	}
	pool := qyproto.NewMultiLinkPool(ls)
	opt := &qyproto.DataOption{
		SrcIP:   "10.10.10.2",
		SrcPort: 45691,
		DstIP:   dstIP,
		DstPort: 4000,
		Area:    zoneFlag,
	}
	samples := make([]time.Duration, 0, probes)
	var lastErr error
	for i := 0; i < probes; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		dctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		start := time.Now()
		sess, _, _, err := pool.DialDataUDP(dctx, opt)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		samples = append(samples, time.Since(start))
		if cerr := sess.Close(); cerr != nil {
			lastErr = cerr
		}
	}
	grade, ok := ScoreRouteSamples(samples, probes)
	if !ok {
		if lastErr != nil {
			return grade, fmt.Errorf("UDP probe failed (%d/%d): %w", len(samples), probes, lastErr)
		}
		return grade, fmt.Errorf("UDP probe loss too high (%d/%d)", len(samples), probes)
	}
	return grade, nil
}

func gradeLinkHeartbeat(ctx context.Context, ls *qyproto.LinkSession, probes int) (RouteGrade, error) {
	if ls == nil {
		return RouteGrade{}, errors.New("nil link session")
	}
	if probes <= 0 {
		probes = 5
	}
	samples := make([]time.Duration, 0, probes)
	var lastErr error
	for i := 0; i < probes; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		if i > 0 {
			t := time.NewTimer(40 * time.Millisecond)
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				lastErr = ctx.Err()
				i = probes
				continue
			}
		}
		pctx, cancel := context.WithTimeout(ctx, 1000*time.Millisecond)
		rtt, err := ls.ProbeHeartbeat(pctx)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		samples = append(samples, rtt)
	}
	grade, ok := ScoreRouteSamples(samples, probes)
	if !ok {
		if lastErr != nil {
			return grade, fmt.Errorf("heartbeat probe failed (%d/%d): %w", len(samples), probes, lastErr)
		}
		return grade, fmt.Errorf("heartbeat probe loss too high (%d/%d)", len(samples), probes)
	}
	return grade, nil
}

// PickGameProbes returns all reachable game-region probe targets from ips,
// ranked by quality tier: (1) HTTP/1.1 keep-alive on :80, (2) HTTPS/1.1
// keep-alive on :443, (3) plain TCP connect on :443, each ordered fastest-first.
// Each IP appears at most once at its highest-quality tier. Never falls back
// to an unrelated external IP like 1.1.1.1.
func PickGameProbes(ctx context.Context, ips []string) []string {
	seenIP := make(map[string]bool, len(ips))
	var out []string
	appendUnique := func(addrs []string) {
		for _, addr := range addrs {
			h, _, err := net.SplitHostPort(addr)
			if err != nil || seenIP[h] {
				continue
			}
			seenIP[h] = true
			out = append(out, addr)
		}
	}
	appendUnique(pickAllProbesWithMode(ctx, ips, "80", probeModeHTTP, false))
	appendUnique(pickAllProbesWithMode(ctx, ips, "443", probeModeHTTPS, false))
	appendUnique(pickAllProbesWithMode(ctx, ips, "443", probeModeTCP, false))
	return out
}

// PickGameProbe selects the single highest-priority game-region probe target
// from ips, or returns "" if none respond.
func PickGameProbe(ctx context.Context, ips []string) string {
	probes := PickGameProbes(ctx, ips)
	if len(probes) == 0 {
		return ""
	}
	return probes[0]
}

// PickHTTPKeepAliveProbe probes candidate public IPv4 addresses concurrently on
// port 80 with HTTP/1.1 keep-alive HEAD requests and returns the first "ip:80"
// that answers without "Connection: close". Returns "" if none qualify.
func PickHTTPKeepAliveProbe(ctx context.Context, ips []string) string {
	return pickProbeWithMode(ctx, ips, "80", probeModeHTTP, false)
}

type probeMode int

const (
	probeModeHTTP probeMode = iota
	probeModeHTTPS
	probeModeTCP
)

func pickHTTPKeepAliveProbePort(ctx context.Context, ips []string, port string, allowLoopback bool) string {
	return pickProbeWithMode(ctx, ips, port, probeModeHTTP, allowLoopback)
}

func checkHTTPKeepAlive(conn net.Conn, ip string, timeout time.Duration) bool {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return false
	}
	req := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", ip)
	if _, err := conn.Write([]byte(req)); err != nil {
		return false
	}
	br := bufio.NewReaderSize(conn, 1024)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(statusLine, "HTTP/") {
		return false
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return false
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			return true
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "connection:") && strings.Contains(lower, "close") {
			return false
		}
	}
}

func pickProbeWithMode(ctx context.Context, ips []string, port string, mode probeMode, allowLoopback bool) string {
	all := pickAllProbesWithMode(ctx, ips, port, mode, allowLoopback)
	if len(all) == 0 {
		return ""
	}
	return all[0]
}

func pickAllProbesWithMode(ctx context.Context, ips []string, port string, mode probeMode, allowLoopback bool) []string {
	seen := make(map[string]bool, len(ips))
	cands := make([]string, 0, len(ips))
	for _, raw := range ips {
		ip := net.ParseIP(strings.TrimSpace(raw)).To4()
		if ip == nil || ip.IsPrivate() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
			continue
		}
		if ip.IsLoopback() && !allowLoopback {
			continue
		}
		s := ip.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		cands = append(cands, s)
	}
	if len(cands) == 0 {
		return nil
	}

	timeout := 600 * time.Millisecond
	if mode == probeModeHTTPS {
		timeout = 800 * time.Millisecond
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type probeOutcome struct {
		addr string
		rtt  time.Duration
	}
	resCh := make(chan probeOutcome, len(cands))
	for _, ip := range cands {
		go func(ip string) {
			addr := net.JoinHostPort(ip, port)
			start := time.Now()
			d := net.Dialer{Timeout: timeout}
			conn, err := d.DialContext(probeCtx, "tcp4", addr)
			if err != nil {
				resCh <- probeOutcome{}
				return
			}
			switch mode {
			case probeModeTCP:
				if cerr := conn.Close(); cerr != nil {
					_ = cerr
				}
				resCh <- probeOutcome{addr: addr, rtt: time.Since(start)}
				return
			case probeModeHTTPS:
				tlsConn := tls.Client(conn, &tls.Config{
					InsecureSkipVerify: true, //nolint:gosec // probing raw IP for latency only
					ServerName:         ip,
					NextProtos:         []string{"http/1.1"},
				})
				defer func() {
					if cerr := tlsConn.Close(); cerr != nil {
						_ = cerr
					}
				}()
				if err := tlsConn.HandshakeContext(probeCtx); err != nil {
					resCh <- probeOutcome{}
					return
				}
				if !checkHTTPKeepAlive(tlsConn, ip, timeout) {
					resCh <- probeOutcome{}
					return
				}
				resCh <- probeOutcome{addr: addr, rtt: time.Since(start)}
				return
			default:
				defer func() {
					if cerr := conn.Close(); cerr != nil {
						_ = cerr
					}
				}()
				if !checkHTTPKeepAlive(conn, ip, timeout) {
					resCh <- probeOutcome{}
					return
				}
				resCh <- probeOutcome{addr: addr, rtt: time.Since(start)}
				return
			}
		}(ip)
	}

	var good []probeOutcome
	for range cands {
		if r := <-resCh; r.addr != "" {
			good = append(good, r)
		}
	}
	sort.Slice(good, func(i, j int) bool { return good[i].rtt < good[j].rtt })
	out := make([]string, len(good))
	for i, r := range good {
		out[i] = r.addr
	}
	return out
}
