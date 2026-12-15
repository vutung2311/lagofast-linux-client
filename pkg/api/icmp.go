package api

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultHopStragglerGrace = 300 * time.Millisecond
	stage2MaxMisses          = 3
)

var icmpSeq uint32

var icmpProbeFn = pingICMPManyCtx

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// PingICMP sends one ICMP echo using an unprivileged datagram ping socket
// (works as root, or for users within net.ipv4.ping_group_range) and returns
// the round-trip time. The kernel assigns the echo identifier and checksum.
func PingICMP(ip string, timeout time.Duration) (time.Duration, error) {
	addr := net.ParseIP(ip).To4()
	if addr == nil {
		return 0, &net.AddrError{Err: "not an IPv4 address", Addr: ip}
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(fd)

	tv := syscall.NsecToTimeval(int64(timeout))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return 0, err
	}

	seq := uint16(atomic.AddUint32(&icmpSeq, 1))
	pkt := make([]byte, 16)
	pkt[0] = 8 // echo request
	binary.BigEndian.PutUint16(pkt[6:], seq)

	var sa syscall.SockaddrInet4
	copy(sa.Addr[:], addr)
	deadline := time.Now().Add(timeout)
	start := time.Now()
	if err := syscall.Sendto(fd, pkt, 0, &sa); err != nil {
		return 0, err
	}
	buf := make([]byte, 128)
	for time.Now().Before(deadline) {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return 0, err
		}
		if n >= 8 && buf[0] == 0 && binary.BigEndian.Uint16(buf[6:]) == seq {
			return time.Since(start), nil
		}
	}
	return 0, syscall.ETIMEDOUT
}

// pingICMPManyCtx sends up to `count` ICMP echoes to ip reusing a single
// unprivileged datagram ping socket, stopping early on ctx cancellation or once
// `maxMisses` probes fail to reply.
func pingICMPManyCtx(ctx context.Context, ip string, count, maxMisses int, interval, timeout time.Duration) []float64 {
	addr := net.ParseIP(ip).To4()
	if addr == nil || count < 1 || ctx.Err() != nil {
		return nil
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP)
	if err != nil {
		return nil
	}
	defer syscall.Close(fd)

	rcvTimeout := timeout
	if rcvTimeout <= 0 || rcvTimeout > 100*time.Millisecond {
		rcvTimeout = 100 * time.Millisecond
	}
	tv := syscall.NsecToTimeval(int64(rcvTimeout))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return nil
	}

	var sa syscall.SockaddrInet4
	copy(sa.Addr[:], addr)

	var pkt [16]byte
	pkt[0] = 8 // echo request
	var buf [128]byte
	samples := make([]float64, 0, count)
	misses := 0

	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		if i > 0 && !sleepWithContext(ctx, interval) {
			break
		}
		seq := uint16(atomic.AddUint32(&icmpSeq, 1))
		binary.BigEndian.PutUint16(pkt[6:], seq)

		deadline := time.Now().Add(timeout)
		start := time.Now()
		if err := syscall.Sendto(fd, pkt[:], 0, &sa); err != nil {
			misses++
			if maxMisses > 0 && misses >= maxMisses {
				break
			}
			continue
		}
		gotReply := false
		for time.Now().Before(deadline) {
			if ctx.Err() != nil {
				return samples
			}
			n, _, err := syscall.Recvfrom(fd, buf[:], 0)
			if err != nil {
				if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
					continue
				}
				break
			}
			if n >= 8 && buf[0] == 0 && binary.BigEndian.Uint16(buf[6:]) == seq {
				samples = append(samples, durationMs(time.Since(start)))
				gotReply = true
				break
			}
		}
		if !gotReply {
			misses++
			if maxMisses > 0 && misses >= maxMisses {
				break
			}
		}
	}
	return samples
}

// scoreHopSamples computes a jitter- and loss-penalized delay (ms) from RTT
// samples. Returns ok=false if packet loss exceeds 34% (more than 2 of 6 lost).
func scoreHopSamples(samples []float64, totalProbes int) (float64, bool) {
	if len(samples) == 0 || totalProbes < 1 {
		return 0, false
	}
	lossRate := float64(totalProbes-len(samples)) / float64(totalProbes)
	if lossRate > 0.34 {
		return 0, false
	}
	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)
	med := sorted[len(sorted)/2]

	var jitterSum float64
	for _, s := range sorted {
		diff := s - med
		if diff < 0 {
			diff = -diff
		}
		jitterSum += diff
	}
	jitter := jitterSum / float64(len(sorted))
	return roundTenth(med + 2.5*jitter + lossRate*150.0), true
}

type hopProbeOutcome struct {
	delay HopDelay
	ok    bool
}

// MeasureHopDelays pings every candidate `count` times with bounded
// concurrency and returns the median delay (ms) of each reachable one, as the
// SDK's ping tool does (ping_result_type "median"). Unreachable candidates
// are omitted.
func MeasureHopDelays(cands []HopCandidate, count int, timeout time.Duration, concurrency int) []HopDelay {
	return MeasureHopDelaysWithGrace(context.Background(), cands, count, timeout, concurrency, 0, 0)
}

// MeasureHopDelaysWithGrace pings every unique candidate `count` times with bounded
// concurrency. When targetCount > 0 and grace > 0, once targetCount replies arrive
// (or the first reply arrives when fewer than targetCount candidates exist), any
// remaining stragglers are cancelled after grace.
func MeasureHopDelaysWithGrace(
	ctx context.Context,
	cands []HopCandidate,
	count int,
	timeout time.Duration,
	concurrency int,
	targetCount int,
	grace time.Duration,
) []HopDelay {
	if count < 1 {
		count = 1
	}
	if concurrency < 1 {
		concurrency = 1
	}

	seen := make(map[string]bool, len(cands))
	ips := make([]string, 0, len(cands))
	for _, c := range cands {
		if c.IP == "" || seen[c.IP] {
			continue
		}
		seen[c.IP] = true
		ips = append(ips, c.IP)
	}
	if len(ips) == 0 {
		return nil
	}

	triggerTarget := targetCount
	if triggerTarget > len(ips) {
		triggerTarget = 1
	}

	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	resultsCh := make(chan hopProbeOutcome, len(ips))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for _, ip := range ips {
		wg.Add(1)
		go func(targetIP string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-probeCtx.Done():
				resultsCh <- hopProbeOutcome{}
				return
			}
			samples := icmpProbeFn(probeCtx, targetIP, count, 0, 0, timeout)
			if len(samples) == 0 {
				resultsCh <- hopProbeOutcome{}
				return
			}
			sort.Float64s(samples)
			resultsCh <- hopProbeOutcome{
				delay: HopDelay{IP: targetIP, Delay: roundTenth(samples[len(samples)/2])},
				ok:    true,
			}
		}(ip)
	}

	var out []HopDelay
	var graceTimer *time.Timer
	var graceCh <-chan time.Time

	for remaining := len(ips); remaining > 0; {
		select {
		case res := <-resultsCh:
			remaining--
			if res.ok {
				out = append(out, res.delay)
				if triggerTarget > 0 && grace > 0 && graceTimer == nil && len(out) >= triggerTarget {
					graceTimer = time.NewTimer(grace)
					graceCh = graceTimer.C
				}
			}
		case <-graceCh:
			cancel()
			remaining = 0
		case <-ctx.Done():
			cancel()
			remaining = 0
		}
	}
	if graceTimer != nil {
		graceTimer.Stop()
	}
	wg.Wait()
	close(resultsCh)
	for res := range resultsCh {
		if res.ok {
			out = append(out, res.delay)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Delay < out[j].Delay })
	return out
}

// MeasureHopDelaysStable performs a two-stage probe:
//  1. Fast 2-probe sweep across all candidates to shortlist the top `topN` lowest-RTT IPs,
//     cancelling stragglers after a short grace period once enough replies arrive.
//  2. Spaced 6-probe stability check (50 ms interval) on those shortlisted IPs,
//     bailing out early once loss exceeds the threshold and penalizing jitter and loss.
func MeasureHopDelaysStable(cands []HopCandidate, topN int, timeout time.Duration, concurrency int) []HopDelay {
	stage1Conc := len(cands)
	if stage1Conc < concurrency {
		stage1Conc = concurrency
	}
	if stage1Conc > 200 {
		stage1Conc = 200
	}
	stage1 := MeasureHopDelaysWithGrace(context.Background(), cands, 2, timeout, stage1Conc, topN, defaultHopStragglerGrace)
	if len(stage1) == 0 {
		return nil
	}
	if topN <= 0 || topN > len(stage1) {
		topN = len(stage1)
	}
	shortlist := stage1[:topN]

	const (
		stage2Probes   = 6
		stage2Interval = 50 * time.Millisecond
	)
	if concurrency < 1 {
		concurrency = 1
	}
	var (
		mu  sync.Mutex
		out []HopDelay
		wg  sync.WaitGroup
	)
	sem := make(chan struct{}, concurrency)
	for _, entry := range shortlist {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			samples := icmpProbeFn(context.Background(), ip, stage2Probes, stage2MaxMisses, stage2Interval, timeout)
			if score, ok := scoreHopSamples(samples, stage2Probes); ok {
				mu.Lock()
				out = append(out, HopDelay{IP: ip, Delay: score})
				mu.Unlock()
			}
		}(entry.IP)
	}
	wg.Wait()
	if len(out) == 0 {
		// Fall back to stage 1 if every shortlisted node failed the strict stage 2 filter.
		return stage1
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Delay < out[j].Delay })
	return out
}

// ProbeICMPStats sends `count` spaced ICMP echo requests to ip and returns the
// individual RTT samples (ms) alongside the total probe count sent.
func ProbeICMPStats(ctx context.Context, ip string, count int, interval, timeout time.Duration) (samples []float64, sent int) {
	if count < 1 {
		count = 1
	}
	return pingICMPManyCtx(ctx, ip, count, 0, interval, timeout), count
}

func roundTenth(v float64) float64 {
	return float64(int64(v*10+0.5)) / 10
}
