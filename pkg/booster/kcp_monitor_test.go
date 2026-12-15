package booster

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestComputeKCPMetrics(t *testing.T) {
	if v, l, ok := ComputeKCPMetrics(nil, 5); ok || v != 0 || l != 100 {
		t.Fatalf("empty samples got (%v, %v, %v), want (0, 100, false)", v, l, ok)
	}
	if v, l, ok := ComputeKCPMetrics([]float64{25.0}, 0); ok || v != 0 || l != 100 {
		t.Fatalf("sent=0 got (%v, %v, %v), want (0, 100, false)", v, l, ok)
	}
	if v, l, ok := ComputeKCPMetrics([]float64{25.0}, 5); !ok || v != 0 || l != 80 {
		t.Fatalf("single sample got (%v, %v, %v), want (0, 80, true)", v, l, ok)
	}

	// Samples [10, 10, 20, 20], mean=15, RMS dev=5.0, 4/5 received => 20% loss.
	v, l, ok := ComputeKCPMetrics([]float64{10, 10, 20, 20}, 5)
	if !ok || v != 5.0 || l != 20.0 {
		t.Fatalf("got (%.2f, %.2f, %v), want (5.00, 20.00, true)", v, l, ok)
	}
}

func TestKCPMonitorRun(t *testing.T) {
	t.Run("pushes initial baseline then adapts and cancels cleanly", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		type pushEvent struct {
			v float64
			l float64
		}
		var (
			mu     sync.Mutex
			pushes []pushEvent
			call   int
		)
		doneCh := make(chan struct{})
		gotThird := make(chan struct{})

		mon := &KCPMonitor{
			TargetIP:     "1.2.3.4",
			InitialDelay: 5 * time.Millisecond,
			Interval:     10 * time.Millisecond,
			BurstCount:   4,
			ProbeFn: func(ctx context.Context, ip string, count int, interval, timeout time.Duration) ([]float64, int) {
				mu.Lock()
				call++
				n := call
				mu.Unlock()
				if n == 1 {
					return []float64{10, 10, 20, 20}, 4
				}
				// Reached earlier, now genuine outage => should push (0, 100).
				return nil, 4
			},
			PushFn: func(v, l float64) error {
				mu.Lock()
				pushes = append(pushes, pushEvent{v, l})
				n := len(pushes)
				mu.Unlock()
				if n == 3 {
					close(gotThird)
				}
				return nil
			},
		}

		go func() {
			defer close(doneCh)
			mon.Run(ctx)
		}()

		select {
		case <-gotThird:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for KCPMonitor pushes")
		}
		cancel()
		<-doneCh

		mu.Lock()
		defer mu.Unlock()
		if len(pushes) < 3 {
			t.Fatalf("expected >= 3 pushes, got %+v", pushes)
		}
		if pushes[0] != (pushEvent{0, 0}) {
			t.Fatalf("first push = %+v, want baseline {0, 0}", pushes[0])
		}
		if pushes[1] != (pushEvent{5, 0}) {
			t.Fatalf("second push = %+v, want {5, 0}", pushes[1])
		}
		if pushes[2] != (pushEvent{0, 100}) {
			t.Fatalf("third push = %+v, want {0, 100}", pushes[2])
		}
	})

	t.Run("stops after 2 zero-reply bursts when ICMP is blocked without pushing 100% loss", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()

		var (
			mu     sync.Mutex
			pushes [][2]float64
			probes int
		)
		mon := &KCPMonitor{
			TargetIP:        "5.6.7.8",
			AssumeReachable: false,
			InitialDelay:    5 * time.Millisecond,
			Interval:        5 * time.Millisecond,
			BurstCount:      5,
			ProbeFn: func(ctx context.Context, ip string, count int, interval, timeout time.Duration) ([]float64, int) {
				mu.Lock()
				probes++
				mu.Unlock()
				return nil, count
			},
			PushFn: func(v, l float64) error {
				mu.Lock()
				pushes = append(pushes, [2]float64{v, l})
				mu.Unlock()
				return nil
			},
		}

		mon.Run(ctx)
		mu.Lock()
		defer mu.Unlock()
		if probes != 2 {
			t.Fatalf("expected monitor to stop after 2 blocked probes, ran %d", probes)
		}
		if len(pushes) != 1 || pushes[0] != [2]float64{0, 0} {
			t.Fatalf("expected only baseline push {0, 0}, got %+v", pushes)
		}
	})
}
