package qyproto

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// UDP data-channel framing constants extracted from HopTunnelUdp::sendConnectData
// and HopTunnelUdp::prependUdpHeader in libproxy.so:
//
//	[0x80, portHi, portLo, ipv4[0], ipv4[1], ipv4[2], ipv4[3], payload...]
const (
	UDPHeaderSize int  = 7
	UDPTagIPv4    byte = 0x80

	udpHandshakeRetryInterval = 400 * time.Millisecond
	udpMaxDatagramSize        = 2048
)

var (
	ErrBadUDPHeader = errors.New("qyproto: invalid UDP tunnel header")
	ErrNotIPv4      = errors.New("qyproto: UDP tunnel header requires IPv4 address")
)

// EncodeUDPPacket prepends the 7-byte HopTunnelUdp IPv4 header to payload.
func EncodeUDPPacket(dstIP net.IP, dstPort uint16, payload []byte) ([]byte, error) {
	ip4 := dstIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("%w: %v", ErrNotIPv4, dstIP)
	}
	pkt := make([]byte, UDPHeaderSize+len(payload))
	pkt[0] = UDPTagIPv4
	binary.BigEndian.PutUint16(pkt[1:3], dstPort)
	copy(pkt[3:7], ip4)
	copy(pkt[UDPHeaderSize:], payload)
	return pkt, nil
}

// DecodeUDPPacket strips and validates the 7-byte HopTunnelUdp IPv4 header.
func DecodeUDPPacket(pkt []byte) (dstIP net.IP, dstPort uint16, payload []byte, err error) {
	if len(pkt) < UDPHeaderSize {
		return nil, 0, nil, fmt.Errorf("%w: packet too short (%d bytes)", ErrBadUDPHeader, len(pkt))
	}
	if pkt[0] != UDPTagIPv4 {
		return nil, 0, nil, fmt.Errorf("%w: unexpected tag 0x%02x", ErrBadUDPHeader, pkt[0])
	}
	dstPort = binary.BigEndian.Uint16(pkt[1:3])
	dstIP = net.IPv4(pkt[3], pkt[4], pkt[5], pkt[6])
	payload = pkt[UDPHeaderSize:]
	return dstIP, dstPort, payload, nil
}

// UDPSession wraps a connected UDP socket that has completed the QyProxy
// DataOption / DataAck handshake.
type UDPSession struct {
	conn *net.UDPConn
}

// DialDataUDP connects over UDP4 to addr, sends DataOption framed with
// DataVerPlain (0x01) matching HopTunnelUdp::sendConnectData (retrying every
// 400ms until ctx expires), and waits for a valid DataAck response.
func DialDataUDP(ctx context.Context, addr string, opt *DataOption) (*UDPSession, *DataAck, error) {
	return DialDataUDPVers(ctx, addr, DataVerPlain, opt)
}

// DialDataUDPVers connects over UDP4 to addr, sends DataOption framed with ver
// (e.g. DataVerPlain or DataVerXOR7), and waits for a valid DataAck response.
func DialDataUDPVers(ctx context.Context, addr string, ver byte, opt *DataOption) (*UDPSession, *DataAck, error) {
	if opt == nil {
		return nil, nil, errors.New("qyproto: nil DataOption")
	}
	dialer := newDialer()
	raw, err := dialer.DialContext(ctx, "udp4", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("qyproto: dial UDP %s: %w", addr, err)
	}
	conn, ok := raw.(*net.UDPConn)
	if !ok {
		_ = raw.Close()
		return nil, nil, fmt.Errorf("qyproto: unexpected UDP conn type %T", raw)
	}

	frame, err := EncodeDataFrame(ver, opt.Marshal())
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(5 * time.Second)
	}

	buf := make([]byte, udpMaxDatagramSize)
	for {
		if ctx.Err() != nil {
			_ = conn.Close()
			return nil, nil, fmt.Errorf("qyproto: UDP handshake %s: %w", addr, ctx.Err())
		}
		if _, err := conn.Write(frame); err != nil {
			_ = conn.Close()
			return nil, nil, fmt.Errorf("qyproto: send UDP DataOption: %w", err)
		}

		readLimit := time.Now().Add(udpHandshakeRetryInterval)
		if readLimit.After(deadline) {
			readLimit = deadline
		}
		_ = conn.SetReadDeadline(readLimit)

		n, rerr := conn.Read(buf)
		if rerr != nil {
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
				if time.Now().Before(deadline) {
					continue
				}
			}
			_ = conn.Close()
			return nil, nil, fmt.Errorf("qyproto: read UDP DataAck: %w", rerr)
		}

		_, payload, ferr := ReadDataFrame(bytes.NewReader(buf[:n]))
		if ferr != nil {
			_ = conn.Close()
			return nil, nil, fmt.Errorf("qyproto: decode UDP DataAck frame: %w", ferr)
		}
		var ack DataAck
		if uerr := ack.Unmarshal(payload); uerr != nil {
			_ = conn.Close()
			return nil, nil, fmt.Errorf("qyproto: decode UDP DataAck: %w", uerr)
		}
		if ack.Error != nil && ack.Error.Code != 0 {
			_ = conn.Close()
			return nil, &ack, ack.Error
		}

		_ = conn.SetReadDeadline(time.Time{})
		return &UDPSession{conn: conn}, &ack, nil
	}
}

// Send wraps payload in the 7-byte HopTunnelUdp header and writes it.
func (s *UDPSession) Send(dstIP net.IP, dstPort uint16, payload []byte) error {
	pkt, err := EncodeUDPPacket(dstIP, dstPort, payload)
	if err != nil {
		return err
	}
	_, err = s.conn.Write(pkt)
	return err
}

// SendInPlace writes the 7-byte HopTunnelUdp IPv4 header directly into buf[0:7]
// ahead of payloadLen bytes already stored at buf[UDPHeaderSize:], then sends
// buf[:UDPHeaderSize+payloadLen] with zero heap allocations and zero payload copy.
func (s *UDPSession) SendInPlace(dstIP4 [4]byte, dstPort uint16, buf []byte, payloadLen int) error {
	total := UDPHeaderSize + payloadLen
	if payloadLen < 0 || len(buf) < total {
		return fmt.Errorf("%w: buffer too small (%d < %d)", ErrBadUDPHeader, len(buf), total)
	}
	buf[0] = UDPTagIPv4
	binary.BigEndian.PutUint16(buf[1:3], dstPort)
	copy(buf[3:7], dstIP4[:])
	_, err := s.conn.Write(buf[:total])
	return err
}

// Recv reads one UDP datagram, validates and strips the 7-byte HopTunnelUdp header.
func (s *UDPSession) Recv(buf []byte) (dstIP net.IP, dstPort uint16, payload []byte, err error) {
	n, err := s.conn.Read(buf)
	if err != nil {
		return nil, 0, nil, err
	}
	return DecodeUDPPacket(buf[:n])
}

// WriteRaw sends an already-framed datagram (used by KCPConn).
func (s *UDPSession) WriteRaw(pkt []byte) (int, error) {
	return s.conn.Write(pkt)
}

// ReadRaw reads a raw datagram into buf (used by KCPConn).
func (s *UDPSession) ReadRaw(buf []byte) (int, error) {
	return s.conn.Read(buf)
}

// SetReadDeadline sets the read deadline on the underlying UDP socket.
func (s *UDPSession) SetReadDeadline(t time.Time) error {
	return s.conn.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline on the underlying UDP socket.
func (s *UDPSession) SetWriteDeadline(t time.Time) error {
	return s.conn.SetWriteDeadline(t)
}

// LocalAddr returns the local UDP address.
func (s *UDPSession) LocalAddr() net.Addr {
	return s.conn.LocalAddr()
}

// RemoteAddr returns the remote relay UDP address.
func (s *UDPSession) RemoteAddr() net.Addr {
	return s.conn.RemoteAddr()
}

// Close closes the underlying UDP socket.
func (s *UDPSession) Close() error {
	if s == nil || s.conn == nil {
		return nil
	}
	return s.conn.Close()
}
