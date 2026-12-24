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
	score := p50 + 1.5*(p95-p50) + 2.0*jitter + 150.0*lossRate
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

// PickGameProbe selects an up-to-date game-region probe target from ips in
// priority order: (1) HTTP/1.1 keep-alive on :80, (2) HTTPS/1.1 keep-alive on
// :443, (3) plain TCP connect on :443. Returns "" if none respond (never falls
// back to an unrelated external IP like 1.1.1.1).
func PickGameProbe(ctx context.Context, ips []string) string {
	if addr := pickProbeWithMode(ctx, ips, "80", probeModeHTTP, false); addr != "" {
		return addr
	}
	if addr := pickProbeWithMode(ctx, ips, "443", probeModeHTTPS, false); addr != "" {
		return addr
	}
	return pickProbeWithMode(ctx, ips, "443", probeModeTCP, false)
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
		return ""
	}

	timeout := 600 * time.Millisecond
	if mode == probeModeHTTPS {
		timeout = 800 * time.Millisecond
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resCh := make(chan string, len(cands))
	for _, ip := range cands {
		go func(ip string) {
			addr := net.JoinHostPort(ip, port)
			d := net.Dialer{Timeout: timeout}
			conn, err := d.DialContext(probeCtx, "tcp4", addr)
			if err != nil {
				resCh <- ""
				return
			}
			switch mode {
			case probeModeTCP:
				if cerr := conn.Close(); cerr != nil {
					_ = cerr
				}
				resCh <- addr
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
					resCh <- ""
					return
				}
				if !checkHTTPKeepAlive(tlsConn, ip, timeout) {
					resCh <- ""
					return
				}
				resCh <- addr
				return
			default:
				defer func() {
					if cerr := conn.Close(); cerr != nil {
						_ = cerr
					}
				}()
				if !checkHTTPKeepAlive(conn, ip, timeout) {
					resCh <- ""
					return
				}
				resCh <- addr
				return
			}
		}(ip)
	}

	for range cands {
		if winner := <-resCh; winner != "" {
			cancel()
			return winner
		}
	}
	return ""
}
