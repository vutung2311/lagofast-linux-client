package qyproto

import (
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// Data-channel CPL header constants extracted from HopTunnelTcp::sendConnectData
// and qyproxy::xorCplDataHeader in libproxy.so:
//
//	[0x00, 0xAE, 0xDB, ver, lenHi, lenLo]
const (
	DataMagic0     byte = 0x00
	DataMagic1     byte = 0xAE
	DataMagic2     byte = 0xDB
	DataHeaderSize int  = 6

	DataVerPlain byte = 0x01
	DataVerXOR4  byte = 0x04
	DataVerXOR7  byte = 0x07
)

var (
	ErrBadDataMagic = errors.New("qyproto: invalid data frame magic")
)

// XORCPLDataPayload applies libproxy.so's xorCplDataHeader MD5 XOR mask
// in-place when ver is DataVerXOR4 or DataVerXOR7. It is its own inverse.
// MD5::getHexdigest() in libproxy.so returns the raw 16-byte MD5 digest.
func XORCPLDataPayload(ver, lenHi, lenLo byte, payload []byte) {
	if ver != DataVerXOR7 && ver != DataVerXOR4 {
		return
	}
	seed := [16]byte{
		0x5d, ver, lenHi, lenLo,
		0x53, 0x14, 0x45, 0x69,
		0x80, 0x1b, 0xeb, 0x71,
		ver, lenHi, lenLo, 0x6e,
	}
	sum := md5.Sum(seed[:])
	for i := range payload {
		payload[i] ^= sum[i&0x0f]
	}
}

// EncodeDataFrame builds a 6-byte data-channel frame with optional XOR masking.
func EncodeDataFrame(ver byte, payload []byte) ([]byte, error) {
	if len(payload) > 0xFFFF {
		return nil, ErrFrameTooLarge
	}
	frame := make([]byte, DataHeaderSize+len(payload))
	frame[0] = DataMagic0
	frame[1] = DataMagic1
	frame[2] = DataMagic2
	frame[3] = ver
	binary.BigEndian.PutUint16(frame[4:6], uint16(len(payload)))
	copy(frame[DataHeaderSize:], payload)
	XORCPLDataPayload(ver, frame[4], frame[5], frame[DataHeaderSize:])
	return frame, nil
}

// WriteDataFrame encodes and writes one data-channel frame to w.
func WriteDataFrame(w io.Writer, ver byte, payload []byte) error {
	frame, err := EncodeDataFrame(ver, payload)
	if err != nil {
		return err
	}
	_, err = w.Write(frame)
	return err
}

// ReadDataFrame reads, validates, and unmasks one data-channel frame from r.
func ReadDataFrame(r io.Reader) (ver byte, payload []byte, err error) {
	var hdr [DataHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	if hdr[0] != DataMagic0 || hdr[1] != DataMagic1 || hdr[2] != DataMagic2 {
		return 0, nil, fmt.Errorf("%w: %02x %02x %02x", ErrBadDataMagic, hdr[0], hdr[1], hdr[2])
	}
	length := int(binary.BigEndian.Uint16(hdr[4:6]))
	if length == 0 {
		return hdr[3], nil, nil
	}
	payload = make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	XORCPLDataPayload(hdr[3], hdr[4], hdr[5], payload)
	return hdr[3], payload, nil
}

// DialDataTCP opens a plain TCP data tunnel to addr, sends a XOR-masked DataOption
// frame (version 0x07), and reads the DataAck response.
func DialDataTCP(ctx context.Context, addr string, opt *DataOption) (net.Conn, *DataAck, error) {
	if opt == nil {
		return nil, nil, errors.New("qyproto: nil DataOption")
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("qyproto: dial data %s: %w", addr, err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return dialDataConn(ctx, conn, DataVerXOR7, opt)
}

// DialDataTLS opens a TLS data tunnel to addr (pinned to QY's relay certificate
// SHA-256 fingerprint), sends an unmasked DataOption frame (version 0x01) matching
// HopTunnelTcp::sendConnectData in TLS mode, and reads the DataAck response.
func DialDataTLS(ctx context.Context, addr string, opt *DataOption) (net.Conn, *DataAck, error) {
	if opt == nil {
		return nil, nil, errors.New("qyproto: nil DataOption")
	}
	var dialer net.Dialer
	rawConn, err := dialer.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("qyproto: dial data TLS %s: %w", addr, err)
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		MinVersion:            tls.VersionTLS12,
		InsecureSkipVerify:    true, // delegates verification to VerifyPeerCertificate pin in client.go
		VerifyPeerCertificate: verifyQYRelayCert,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("qyproto: data TLS handshake %s: %w", addr, err)
	}
	return dialDataConn(ctx, tlsConn, DataVerPlain, opt)
}

func dialDataConn(ctx context.Context, conn net.Conn, ver byte, opt *DataOption) (net.Conn, *DataAck, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	if err := WriteDataFrame(conn, ver, opt.Marshal()); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("qyproto: send DataOption: %w", err)
	}

	_, payload, err := ReadDataFrame(conn)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("qyproto: read DataAck: %w", err)
	}

	var ack DataAck
	if err := ack.Unmarshal(payload); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("qyproto: decode DataAck: %w", err)
	}
	if ack.Error != nil && ack.Error.Code != 0 {
		_ = conn.Close()
		return nil, &ack, ack.Error
	}
	return conn, &ack, nil
}
