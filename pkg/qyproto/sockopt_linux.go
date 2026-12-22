//go:build linux

package qyproto

import (
	"net"
	"strings"
	"sync/atomic"
	"syscall"
)

var bypassMark atomic.Int32

// SetBypassMark sets the Linux SO_MARK applied to every outbound socket dialed
// by qyproto so netfilter redirect/TPROXY rules never loop relay traffic back.
func SetBypassMark(mark int) {
	bypassMark.Store(int32(mark))
}

// GetBypassMark returns the currently configured SO_MARK (0 when unset).
func GetBypassMark() int {
	return int(bypassMark.Load())
}

func newDialer() net.Dialer {
	return net.Dialer{
		Control: func(network, _ string, c syscall.RawConn) error {
			mark := GetBypassMark()
			isTCP := strings.HasPrefix(network, "tcp")
			var ctrlErr error
			if err := c.Control(func(fd uintptr) {
				if mark != 0 {
					if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark); err != nil {
						ctrlErr = err
						return
					}
				}
				if isTCP {
					_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_QUICKACK, 1)
				}
			}); err != nil {
				return err
			}
			return ctrlErr
		},
	}
}
