//go:build linux

package qyproto

import (
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func bbrAvailable() bool {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
	if err != nil {
		return false
	}
	return slices.Contains(strings.Fields(string(raw)), "bbr")
}

func TestTuneSocketFD_TCPOptions(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socket TCP failed: %v", err)
	}
	defer unix.Close(fd)

	if err := TuneSocketFD(fd, true, false); err != nil {
		t.Fatalf("TuneSocketFD TCP failed: %v", err)
	}

	checks := []struct {
		name  string
		level int
		opt   int
		want  int
	}{
		{"TCP_NODELAY", unix.IPPROTO_TCP, unix.TCP_NODELAY, 1},
		{"TCP_NOTSENT_LOWAT", unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, 8192},
		{"TCP_THIN_LINEAR_TIMEOUTS", unix.IPPROTO_TCP, unix.TCP_THIN_LINEAR_TIMEOUTS, 1},
		{"TCP_USER_TIMEOUT", unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 8000},
		{"IP_TOS", unix.IPPROTO_IP, unix.IP_TOS, 0xb8},
		{"SO_PRIORITY", unix.SOL_SOCKET, unix.SO_PRIORITY, 6},
	}
	for _, c := range checks {
		got, err := unix.GetsockoptInt(fd, c.level, c.opt)
		if err != nil {
			t.Fatalf("GetsockoptInt(%s) failed: %v", c.name, err)
		}
		if got != c.want {
			t.Fatalf("%s = %d (0x%x), want %d (0x%x)", c.name, got, got, c.want, c.want)
		}
	}
	if bbrAvailable() {
		cc, err := unix.GetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION)
		if err != nil {
			t.Fatalf("GetsockoptString(TCP_CONGESTION) failed: %v", err)
		}
		if cc != "bbr" {
			t.Fatalf("TCP_CONGESTION = %q, want %q", cc, "bbr")
		}
	}
}

func TestTuneSocketFD_UDPOptions(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socket UDP failed: %v", err)
	}
	defer unix.Close(fd)

	initRcv, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
	if err != nil {
		t.Fatalf("GetsockoptInt(SO_RCVBUF before) failed: %v", err)
	}
	initSnd, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF)
	if err != nil {
		t.Fatalf("GetsockoptInt(SO_SNDBUF before) failed: %v", err)
	}

	if err := TuneSocketFD(fd, false, false); err != nil {
		t.Fatalf("TuneSocketFD UDP failed: %v", err)
	}

	tos, err := unix.GetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TOS)
	if err != nil {
		t.Fatalf("GetsockoptInt(IP_TOS) failed: %v", err)
	}
	if tos != 0xb8 {
		t.Fatalf("UDP IP_TOS = 0x%x, want 0xb8", tos)
	}
	prio, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PRIORITY)
	if err != nil {
		t.Fatalf("GetsockoptInt(SO_PRIORITY) failed: %v", err)
	}
	if prio != 6 {
		t.Fatalf("UDP SO_PRIORITY = %d, want 6", prio)
	}
	gotRcv, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
	if err != nil {
		t.Fatalf("GetsockoptInt(SO_RCVBUF after) failed: %v", err)
	}
	gotSnd, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF)
	if err != nil {
		t.Fatalf("GetsockoptInt(SO_SNDBUF after) failed: %v", err)
	}
	if gotRcv < initRcv {
		t.Fatalf("expected UDP SO_RCVBUF not shrunk below %d, got %d", initRcv, gotRcv)
	}
	if gotSnd < initSnd {
		t.Fatalf("expected UDP SO_SNDBUF not shrunk below %d, got %d", initSnd, gotSnd)
	}
	if initRcv < udpMinRcvBuf && gotRcv <= initRcv {
		t.Fatalf("expected UDP SO_RCVBUF raised above %d, got %d", initRcv, gotRcv)
	}
	if initSnd < udpMinSndBuf && gotSnd <= initSnd {
		t.Fatalf("expected UDP SO_SNDBUF raised above %d, got %d", initSnd, gotSnd)
	}
}

func TestTuneSocketFD_IPv6QoS(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socket UDPv6 failed: %v", err)
	}
	defer unix.Close(fd)

	if err := TuneSocketFD(fd, false, true); err != nil {
		t.Fatalf("TuneSocketFD UDPv6 failed: %v", err)
	}

	tclass, err := unix.GetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_TCLASS)
	if err != nil {
		t.Fatalf("GetsockoptInt(IPV6_TCLASS) failed: %v", err)
	}
	if tclass != 0xb8 {
		t.Fatalf("UDPv6 IPV6_TCLASS = 0x%x, want 0xb8", tclass)
	}
	prio, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PRIORITY)
	if err != nil {
		t.Fatalf("GetsockoptInt(SO_PRIORITY) failed: %v", err)
	}
	if prio != 6 {
		t.Fatalf("UDPv6 SO_PRIORITY = %d, want 6", prio)
	}
}
