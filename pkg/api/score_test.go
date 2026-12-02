package api

import (
	"testing"
	"time"
)

func TestDurationMsKeepsSubMillisecondPrecision(t *testing.T) {
	if got := durationMs(1900 * time.Microsecond); got != 1.9 {
		t.Fatalf("durationMs(1.9ms) = %v", got)
	}
	// 31.9 ms avg / 0.9 ms jitter must score worse than 31.0 ms / 0.2 ms.
	a := durationMs(31900*time.Microsecond) + 2.5*durationMs(900*time.Microsecond)
	b := durationMs(31000*time.Microsecond) + 2.5*durationMs(200*time.Microsecond)
	if !(b < a) {
		t.Fatalf("expected b (%v) < a (%v)", b, a)
	}
}

func TestScoreNodeSamples(t *testing.T) {
	stableMed, stableScore, ok := scoreNodeSamples([]time.Duration{
		30 * time.Millisecond,
		31 * time.Millisecond,
		30 * time.Millisecond,
		31 * time.Millisecond,
		30 * time.Millisecond,
		31 * time.Millisecond,
	}, 6)
	if !ok {
		t.Fatal("stable samples should pass")
	}
	if stableMed != 31*time.Millisecond {
		t.Fatalf("median = %v, want 31ms", stableMed)
	}

	// Single tail spike should penalize score even with low median.
	_, spikyScore, ok := scoreNodeSamples([]time.Duration{
		29 * time.Millisecond,
		30 * time.Millisecond,
		30 * time.Millisecond,
		30 * time.Millisecond,
		31 * time.Millisecond,
		110 * time.Millisecond,
	}, 6)
	if !ok {
		t.Fatal("spiky samples with 0% loss should pass")
	}
	if spikyScore <= stableScore+30 {
		t.Fatalf("expected tail-spike score (%.2f) >> stable score (%.2f)", spikyScore, stableScore)
	}

	// >40% packet loss (3/6 failed = 50% loss) must be disqualified.
	if _, _, ok := scoreNodeSamples([]time.Duration{
		30 * time.Millisecond,
		30 * time.Millisecond,
		30 * time.Millisecond,
	}, 6); ok {
		t.Fatal("50% packet loss should be disqualified")
	}
}
