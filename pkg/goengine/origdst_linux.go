//go:build linux

package goengine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	soOriginalDst    = 80 // linux/netfilter_ipv4.h SO_ORIGINAL_DST
	ipTransparent    = 19 // linux/in.h IP_TRANSPARENT
	ipRecvOrigDst    = 20 // linux/in.h IP_RECVORIGDSTADDR
	ipOrigDstAddr    = 20 // linux/in.h IP_ORIGDSTADDR
	tcpQuickAckOpt   = 12 // linux/tcp.h TCP_QUICKACK
	sockaddrInLength = 16
)

// OriginalDstTCP reads the pre-NAT IPv4 destination (ip, port) of a redirected
// kernel TCP connection via SO_ORIGINAL_DST.
func OriginalDstTCP(conn *net.TCPConn) (net.IP, uint16, error) {
	if conn == nil {
		return nil, 0, errors.New("goengine: nil TCPConn")
	}
	rc, err := conn.SyscallConn()
	if err != nil {
		return nil, 0, err
	}
	var raw [sockaddrInLength]byte
	rawLen := uint32(len(raw))
	var sockErr error
	if err := rc.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			syscall.IPPROTO_IP,
			soOriginalDst,
			uintptr(unsafe.Pointer(&raw[0])),
			uintptr(unsafe.Pointer(&rawLen)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	}); err != nil {
		return nil, 0, err
	}
	if sockErr != nil {
		return nil, 0, fmt.Errorf("goengine: getsockopt SO_ORIGINAL_DST: %w", sockErr)
	}
	port := binary.BigEndian.Uint16(raw[2:4])
	ip := net.IPv4(raw[4], raw[5], raw[6], raw[7])
	return ip, port, nil
}

// SetTCPQuickAck re-arms Linux TCP_QUICKACK on conn (best-effort).
func SetTCPQuickAck(conn *net.TCPConn) {
	if conn == nil {
		return
	}
	rc, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpQuickAckOpt, 1)
	})
}

// ListenUDPTransparent binds a UDP4 listener with SO_REUSEADDR, IP_TRANSPARENT,
// and IP_RECVORIGDSTADDR for Linux TPROXY interception.
func ListenUDPTransparent(addr string) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var ctrlErr error
			if err := c.Control(func(fd uintptr) {
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
					ctrlErr = err
					return
				}
				if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipTransparent, 1); err != nil {
					ctrlErr = err
					return
				}
				if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipRecvOrigDst, 1); err != nil {
					ctrlErr = err
					return
				}
			}); err != nil {
				return err
			}
			return ctrlErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", addr)
	if err != nil {
		return nil, fmt.Errorf("goengine: transparent UDP listen %s: %w", addr, err)
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("goengine: unexpected packet conn type %T", pc)
	}
	return uc, nil
}

// ParseOrigDstCmsg extracts the original IPv4 destination (ip, port) from an
// IP_RECVORIGDSTADDR ancillary control message buffer.
func ParseOrigDstCmsg(oob []byte) (net.IP, uint16, error) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, 0, err
	}
	for _, m := range msgs {
		if m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == ipOrigDstAddr {
			if len(m.Data) < 8 {
				return nil, 0, fmt.Errorf("goengine: short IP_ORIGDSTADDR payload (%d bytes)", len(m.Data))
			}
			port := binary.BigEndian.Uint16(m.Data[2:4])
			ip := net.IPv4(m.Data[4], m.Data[5], m.Data[6], m.Data[7])
			return ip, port, nil
		}
	}
	return nil, 0, errors.New("goengine: IP_ORIGDSTADDR control message not found")
}

const (
	udpReplyMaxEntries = 256
	udpReplyIdleTTL    = 60 * time.Second
)

type udpReplyKey [6]byte

type udpReplyEntry struct {
	fd       int
	lastUsed time.Time
}

// UDPReplyPool caches IP_TRANSPARENT UDP sockets keyed by spoofed source
// IPv4:port so high-PPS reply paths avoid socket/bind/close syscalls per packet.
type UDPReplyPool struct {
	mu      sync.Mutex
	entries map[udpReplyKey]*udpReplyEntry
	closed  bool
}

// NewUDPReplyPool returns an initialized reply socket cache.
func NewUDPReplyPool() *UDPReplyPool {
	return &UDPReplyPool{
		entries: make(map[udpReplyKey]*udpReplyEntry),
	}
}

func openTransparentUDPSocket(src4 net.IP, srcPort uint16, bypassMark int) (int, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP)
	if err != nil {
		return -1, err
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, ipTransparent, 1); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	if bypassMark != 0 {
		if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, bypassMark); err != nil {
			_ = syscall.Close(fd)
			return -1, err
		}
	}
	saSrc := &syscall.SockaddrInet4{Port: int(srcPort)}
	copy(saSrc.Addr[:], src4)
	if err := syscall.Bind(fd, saSrc); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

// SendFrom sends payload spoofed as srcIP:srcPort to dst, reusing a cached
// IP_TRANSPARENT socket when available.
func (p *UDPReplyPool) SendFrom(srcIP net.IP, srcPort uint16, dst *net.UDPAddr, payload []byte, bypassMark int) error {
	src4 := srcIP.To4()
	if src4 == nil {
		return errors.New("goengine: SendFrom requires IPv4 source")
	}
	dst4 := dst.IP.To4()
	if dst4 == nil {
		return errors.New("goengine: SendFrom requires IPv4 destination")
	}
	var key udpReplyKey
	copy(key[0:4], src4)
	binary.BigEndian.PutUint16(key[4:6], srcPort)

	saDst := &syscall.SockaddrInet4{Port: dst.Port}
	copy(saDst.Addr[:], dst4)

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return net.ErrClosed
	}

	now := time.Now()
	if entry, ok := p.entries[key]; ok {
		entry.lastUsed = now
		if err := syscall.Sendto(entry.fd, payload, 0, saDst); err == nil {
			return nil
		}
		_ = syscall.Close(entry.fd)
		delete(p.entries, key)
	}

	// Evict stale or oldest entries when at capacity.
	if len(p.entries) >= udpReplyMaxEntries {
		var oldestKey udpReplyKey
		var oldestTime time.Time
		hasOldest := false
		for k, e := range p.entries {
			if now.Sub(e.lastUsed) >= udpReplyIdleTTL {
				_ = syscall.Close(e.fd)
				delete(p.entries, k)
				continue
			}
			if !hasOldest || e.lastUsed.Before(oldestTime) {
				oldestKey = k
				oldestTime = e.lastUsed
				hasOldest = true
			}
		}
		if len(p.entries) >= udpReplyMaxEntries && hasOldest {
			_ = syscall.Close(p.entries[oldestKey].fd)
			delete(p.entries, oldestKey)
		}
	}

	fd, err := openTransparentUDPSocket(src4, srcPort, bypassMark)
	if err != nil {
		return err
	}
	if err := syscall.Sendto(fd, payload, 0, saDst); err != nil {
		_ = syscall.Close(fd)
		return err
	}
	p.entries[key] = &udpReplyEntry{fd: fd, lastUsed: now}
	return nil
}

// Close closes every cached transparent UDP reply socket.
func (p *UDPReplyPool) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for k, e := range p.entries {
		_ = syscall.Close(e.fd)
		delete(p.entries, k)
	}
}

// SendUDPFrom sends a single UDP4 datagram spoofed as coming from srcIP:srcPort
// via IP_TRANSPARENT without caching the socket.
func SendUDPFrom(srcIP net.IP, srcPort uint16, dst *net.UDPAddr, payload []byte, bypassMark int) error {
	src4 := srcIP.To4()
	if src4 == nil {
		return errors.New("goengine: SendUDPFrom requires IPv4 source")
	}
	dst4 := dst.IP.To4()
	if dst4 == nil {
		return errors.New("goengine: SendUDPFrom requires IPv4 destination")
	}
	fd, err := openTransparentUDPSocket(src4, srcPort, bypassMark)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	saDst := &syscall.SockaddrInet4{Port: dst.Port}
	copy(saDst.Addr[:], dst4)
	return syscall.Sendto(fd, payload, 0, saDst)
}
