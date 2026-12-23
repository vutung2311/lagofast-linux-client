//go:build linux

package qyproto

import (
	"net"
	"strings"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	udpMinRcvBuf = 2 * 1024 * 1024
	udpMinSndBuf = 1 * 1024 * 1024
	soBusyPoll   = 46 // linux/socket.h SO_BUSY_POLL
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

// TuneSocketFD applies low-latency gaming QoS, TCP congestion/timeout options,
// UDP buffer floors, and the configured SO_MARK to an open socket fd.
func TuneSocketFD(fd int, isTCP, isIPv6 bool) error {
	if mark := GetBypassMark(); mark != 0 {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, mark); err != nil {
			return err
		}
	}
	if isIPv6 {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_TCLASS, 0xb8)
	} else {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TOS, 0xb8)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PRIORITY, 6)

	if isTCP {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NODELAY, 1)
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_QUICKACK, 1)
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, 8192)
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_THIN_LINEAR_TIMEOUTS, 1)
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 8000)
		_ = unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr")
	} else {
		if cur, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF); err == nil && cur < udpMinRcvBuf {
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, udpMinRcvBuf)
		}
		if cur, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF); err == nil && cur < udpMinSndBuf {
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, udpMinSndBuf)
		}
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, soBusyPoll, 50); err != nil {
			// Ignore expected EPERM/ENOPROTOOPT when unprivileged or unsupported.
			if err != unix.EPERM && err != unix.ENOPROTOOPT && err != unix.EINVAL {
				return err
			}
		}
	}
	return nil
}

func newDialer() net.Dialer {
	return net.Dialer{
		Control: func(network, _ string, c syscall.RawConn) error {
			isTCP := strings.HasPrefix(network, "tcp")
			isIPv6 := strings.HasSuffix(network, "6")
			var ctrlErr error
			if err := c.Control(func(fd uintptr) {
				ctrlErr = TuneSocketFD(int(fd), isTCP, isIPv6)
			}); err != nil {
				return err
			}
			return ctrlErr
		},
	}
}
