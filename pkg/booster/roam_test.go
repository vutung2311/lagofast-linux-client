package booster

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGatewayWatcherDetectsChangeAndMissing(t *testing.T) {
	t.Run("detects gateway change and invokes OnChange", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var (
			mu      sync.Mutex
			step    int
			changes []string
		)
		changed := make(chan struct{})
		done := make(chan error, 1)

		w := &GatewayWatcher{
			Interval:        5 * time.Millisecond,
			MaxMissingTicks: 3,
			GatewayFn: func() (string, string, error) {
				mu.Lock()
				defer mu.Unlock()
				step++
				if step == 1 {
					return "192.168.88.1", "wlan0", nil
				}
				return "192.168.1.1", "eth0", nil
			},
			OnChange: func(oldGW, oldDev, newGW, newDev string) error {
				mu.Lock()
				changes = append(changes, oldGW+"/"+oldDev+"->"+newGW+"/"+newDev)
				mu.Unlock()
				close(changed)
				return nil
			},
		}

		go func() {
			done <- w.Run(ctx, "192.168.88.1", "wlan0")
		}()

		select {
		case <-changed:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for gateway change callback")
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("unexpected error on cancel: %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(changes) != 1 || changes[0] != "192.168.88.1/wlan0->192.168.1.1/eth0" {
			t.Fatalf("unexpected changes: %v", changes)
		}
	})

	t.Run("returns error after MaxMissingTicks consecutive failures", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()

		w := &GatewayWatcher{
			Interval:        5 * time.Millisecond,
			MaxMissingTicks: 2,
			GatewayFn: func() (string, string, error) {
				return "", "", errors.New("no default route")
			},
		}

		err := w.Run(ctx, "192.168.88.1", "wlan0")
		if err == nil || !strings.Contains(err.Error(), "default gateway unavailable") {
			t.Fatalf("expected gateway unavailable error, got %v", err)
		}
	})
}
