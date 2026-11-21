package api

import (
	"encoding/binary"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var icmpSeq uint32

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

// pingICMPMany sends `count` ICMP echoes to ip reusing a single unprivileged
// datagram ping socket, optionally sleeping `interval` between probes, and
// returns all successful RTTs in milliseconds.
func pingICMPMany(ip string, count int, interval, timeout time.Duration) []float64 {
	addr := net.ParseIP(ip).To4()
	if addr == nil || count < 1 {
		return nil
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP)
	if err != nil {
		return nil
	}
	defer syscall.Close(fd)

	tv := syscall.NsecToTimeval(int64(timeout))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return nil
	}

	var sa syscall.SockaddrInet4
	copy(sa.Addr[:], addr)

	var pkt [16]byte
	pkt[0] = 8 // echo request
	var buf [128]byte
	samples := make([]float64, 0, count)

	for i := 0; i < count; i++ {
		if i > 0 && interval > 0 {
			time.Sleep(interval)
		}
		seq := uint16(atomic.AddUint32(&icmpSeq, 1))
		binary.BigEndian.PutUint16(pkt[6:], seq)

		deadline := time.Now().Add(timeout)
		start := time.Now()
		if err := syscall.Sendto(fd, pkt[:], 0, &sa); err != nil {
			continue
		}
		for time.Now().Before(deadline) {
			n, _, err := syscall.Recvfrom(fd, buf[:], 0)
			if err != nil {
				break
			}
			if n >= 8 && buf[0] == 0 && binary.BigEndian.Uint16(buf[6:]) == seq {
				samples = append(samples, durationMs(time.Since(start)))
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

// MeasureHopDelays pings every candidate `count` times with bounded
// concurrency and returns the median delay (ms) of each reachable one, as the
// SDK's ping tool does (ping_result_type "median"). Unreachable candidates
// are omitted.
func MeasureHopDelays(cands []HopCandidate, count int, timeout time.Duration, concurrency int) []HopDelay {
	if count < 1 {
		count = 1
	}
	if concurrency < 1 {
		concurrency = 1
	}
	var (
		mu  sync.Mutex
		out []HopDelay
		wg  sync.WaitGroup
	)
	sem := make(chan struct{}, concurrency)
	seen := map[string]bool{}
	for _, c := range cands {
		if c.IP == "" || seen[c.IP] {
			continue
		}
		seen[c.IP] = true
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			samples := pingICMPMany(ip, count, 0, timeout)
			if len(samples) == 0 {
				return
			}
			sort.Float64s(samples)
			mu.Lock()
			out = append(out, HopDelay{IP: ip, Delay: roundTenth(samples[len(samples)/2])})
			mu.Unlock()
		}(c.IP)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Delay < out[j].Delay })
	return out
}

// MeasureHopDelaysStable performs a two-stage probe:
//  1. Fast 2-probe sweep across all candidates to shortlist the top `topN` lowest-RTT IPs.
//  2. Spaced 6-probe stability check (50 ms interval) on those shortlisted IPs,
//     penalizing jitter and packet loss so multi_hop_shortest_path avoids unstable entries.
func MeasureHopDelaysStable(cands []HopCandidate, topN int, timeout time.Duration, concurrency int) []HopDelay {
	stage1 := MeasureHopDelays(cands, 2, timeout, concurrency)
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
			samples := pingICMPMany(ip, stage2Probes, stage2Interval, timeout)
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

func roundTenth(v float64) float64 {
	return float64(int64(v*10+0.5)) / 10
}
