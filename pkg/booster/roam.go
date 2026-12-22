package booster

import (
	"context"
	"fmt"
	"time"

	"github.com/lagofast/lagofast-vpn/pkg/tunnel"
)

const (
	defaultGatewayPollInterval = 3 * time.Second
	defaultGatewayMaxMissing   = 3
)

// GatewayWatcher polls the default IPv4 route and notifies OnChange when the
// gateway or egress interface changes (e.g. Wi-Fi <-> Ethernet roaming or DHCP
// renewal). It returns an error if the gateway stays unavailable past MaxMissingTicks.
type GatewayWatcher struct {
	Interval        time.Duration
	MaxMissingTicks int
	GatewayFn       func() (gw, dev string, err error)
	OnChange        func(oldGW, oldDev, newGW, newDev string) error
	Logf            func(format string, args ...any)
}

// Run monitors the default gateway until ctx is cancelled or the gateway stays missing.
func (w *GatewayWatcher) Run(ctx context.Context, initialGW, initialDev string) error {
	if w == nil {
		return nil
	}
	interval := w.Interval
	if interval <= 0 {
		interval = defaultGatewayPollInterval
	}
	maxMissing := w.MaxMissingTicks
	if maxMissing <= 0 {
		maxMissing = defaultGatewayMaxMissing
	}
	gwFn := w.GatewayFn
	if gwFn == nil {
		gwFn = tunnel.DefaultGateway
	}

	curGW, curDev := initialGW, initialDev
	missing := 0

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}

		gw, dev, err := gwFn()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil || gw == "" || dev == "" {
			missing++
			if missing >= maxMissing {
				return fmt.Errorf("default gateway unavailable for %d checks", missing)
			}
			continue
		}
		missing = 0

		if gw != curGW || dev != curDev {
			if w.Logf != nil {
				w.Logf("[LagoFast] Default gateway changed (%s/%s -> %s/%s); refreshing bypass routes\n",
					curGW, curDev, gw, dev)
			}
			if w.OnChange != nil {
				if cerr := w.OnChange(curGW, curDev, gw, dev); cerr != nil {
					return cerr
				}
			}
			curGW, curDev = gw, dev
		}
	}
}
