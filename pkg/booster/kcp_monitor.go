package booster

import (
	"context"
	"math"
	"time"

	"github.com/lagofast/lagofast-vpn/pkg/api"
)

const (
	defaultKCPInitialDelay = 1500 * time.Millisecond
	defaultKCPProbeIntvl   = 5 * time.Second
	defaultKCPBurstCount   = 5
	defaultKCPBurstSpace   = 100 * time.Millisecond
	defaultKCPProbeTimeout = 400 * time.Millisecond
)

// ComputeKCPMetrics computes RTT RMS deviation (ms) and packet loss percentage (%)
// from a burst of ICMP RTT samples. Both metrics are rounded to 2 decimal places
// so RapidJSON float parsing in QyProxy's KcpVO::setKcpDup matches exact tiers.
func ComputeKCPMetrics(samples []float64, sent int) (delayVarianceMs, lostRatePct float64, ok bool) {
	if sent <= 0 || len(samples) == 0 {
		return 0, 100, false
	}

	lost := sent - len(samples)
	if lost < 0 {
		lost = 0
	}
	lostRatePct = float64(lost) / float64(sent) * 100.0
	if lostRatePct < 0 {
		lostRatePct = 0
	} else if lostRatePct > 100 {
		lostRatePct = 100
	}

	if len(samples) == 1 {
		return 0, roundHundredth(lostRatePct), true
	}

	var sum float64
	for _, s := range samples {
		sum += s
	}
	mean := sum / float64(len(samples))

	var sqDiffSum float64
	for _, s := range samples {
		d := s - mean
		sqDiffSum += d * d
	}
	delayVarianceMs = math.Sqrt(sqDiffSum / float64(len(samples)))
	return roundHundredth(delayVarianceMs), roundHundredth(lostRatePct), true
}

func roundHundredth(v float64) float64 {
	return math.Round(v*100) / 100
}

// KCPMonitor periodically probes the active relay entry IP and pushes live
// delayVariance / lostRate metrics into QyProxyClient::setConfigProcessing so
// KcpVO::setKcpDup dynamically adapts duplication (1x..5x).
type KCPMonitor struct {
	TargetIP        string
	AssumeReachable bool
	InitialDelay    time.Duration
	Interval        time.Duration
	BurstCount      int
	BurstSpacing    time.Duration
	ProbeTimeout    time.Duration
	ProbeFn         func(ctx context.Context, ip string, count int, interval, timeout time.Duration) (samples []float64, sent int)
	PushFn          func(delayVarianceMs, lostRatePct float64) error
	Logf            func(format string, args ...any)
}

// Run pushes the initial clean baseline and continues periodic telemetry pushes until ctx is cancelled.
func (m *KCPMonitor) Run(ctx context.Context) {
	if m == nil || m.TargetIP == "" || m.PushFn == nil {
		return
	}

	initialDelay := m.InitialDelay
	if initialDelay <= 0 {
		initialDelay = defaultKCPInitialDelay
	}
	interval := m.Interval
	if interval <= 0 {
		interval = defaultKCPProbeIntvl
	}
	burstCount := m.BurstCount
	if burstCount <= 0 {
		burstCount = defaultKCPBurstCount
	}
	burstSpacing := m.BurstSpacing
	if burstSpacing <= 0 {
		burstSpacing = defaultKCPBurstSpace
	}
	probeTimeout := m.ProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = defaultKCPProbeTimeout
	}
	probeFn := m.ProbeFn
	if probeFn == nil {
		probeFn = api.ProbeICMPStats
	}

	initTimer := time.NewTimer(initialDelay)
	select {
	case <-ctx.Done():
		initTimer.Stop()
		return
	case <-initTimer.C:
	}

	// Deterministic baseline initialization so KcpVO.adaptiveDup starts at 1.
	_ = m.PushFn(0, 0)

	everReplied := false
	unreachedStreak := 0

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		samples, sent := probeFn(ctx, m.TargetIP, burstCount, burstSpacing, probeTimeout)
		if ctx.Err() != nil {
			return
		}

		if len(samples) > 0 {
			everReplied = true
			unreachedStreak = 0
			variance, lostRate, _ := ComputeKCPMetrics(samples, sent)
			_ = m.PushFn(variance, lostRate)
			continue
		}

		if everReplied || m.AssumeReachable {
			_ = m.PushFn(0, 100)
			continue
		}

		unreachedStreak++
		if unreachedStreak >= 2 {
			if m.Logf != nil {
				m.Logf("[LagoFast] KCP telemetry: ICMP probes to %s are blocked; keeping forced KCP tunnel at 1x\n", m.TargetIP)
			}
			return
		}
	}
}
