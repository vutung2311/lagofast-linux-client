package qyproto

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// SHA-256 fingerprint of QY's shared self-signed relay certificate
// (CN=QY, emailAddress=qiyou.cn, valid 2024-03-07 to 2034-03-05, X.509 v1 CN-only).
var qyRelayCertSHA256 = [32]byte{
	0x23, 0x60, 0x29, 0x3f, 0xed, 0x4e, 0xc2, 0xed,
	0xf5, 0x8d, 0x25, 0x69, 0xbe, 0xf3, 0xd5, 0xc5,
	0xd0, 0x37, 0xf2, 0x41, 0x20, 0x83, 0x61, 0x59,
	0x65, 0xe8, 0x1c, 0x56, 0x50, 0x6f, 0xd2, 0xd0,
}

func verifyQYRelayCert(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	if len(rawCerts) == 0 {
		return errors.New("qyproto: relay presented no TLS certificate")
	}
	sum := sha256.Sum256(rawCerts[0])
	if subtle.ConstantTimeCompare(sum[:], qyRelayCertSHA256[:]) != 1 {
		return fmt.Errorf("qyproto: relay TLS certificate pin mismatch (got %x)", sum[:])
	}
	return nil
}

// ControlClient speaks QyProxy's CPL control channel over TCP or TLS.
type ControlClient struct {
	conn net.Conn
	wmu  sync.Mutex
	rmu  sync.Mutex
}

// DialControl connects to a relay's plain TCP control port, sends a CPL Connect
// request, reads the ConnectAck response, and returns an error if the relay
// rejects the session.
func DialControl(ctx context.Context, entryAddr string, req *Connect) (*ControlClient, *ConnectAck, error) {
	if req == nil {
		return nil, nil, fmt.Errorf("qyproto: nil Connect request")
	}
	dialer := newDialer()
	conn, err := dialer.DialContext(ctx, "tcp4", entryAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("qyproto: dial control %s: %w", entryAddr, err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return dialControlConn(ctx, conn, req)
}

// DialControlTLS connects to a relay's TLS control port, pins the peer
// certificate to QY's relay certificate SHA-256 fingerprint, and exchanges CPL
// Connect / ConnectAck.
func DialControlTLS(ctx context.Context, entryAddr string, req *Connect) (*ControlClient, *ConnectAck, error) {
	if req == nil {
		return nil, nil, fmt.Errorf("qyproto: nil Connect request")
	}
	dialer := newDialer()
	rawConn, err := dialer.DialContext(ctx, "tcp4", entryAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("qyproto: dial control TLS %s: %w", entryAddr, err)
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		MinVersion:            tls.VersionTLS12,
		InsecureSkipVerify:    true, // delegates verification to VerifyPeerCertificate pin above
		VerifyPeerCertificate: verifyQYRelayCert,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("qyproto: TLS handshake %s: %w", entryAddr, err)
	}
	return dialControlConn(ctx, tlsConn, req)
}

func dialControlConn(ctx context.Context, conn net.Conn, req *Connect) (*ControlClient, *ConnectAck, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	if err := WriteCPLFrame(conn, CPLMsgConnect, req.Marshal()); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("qyproto: send Connect: %w", err)
	}

	msgType, payload, err := ReadCPLFrame(conn)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("qyproto: read ConnectAck: %w", err)
	}
	if msgType != CPLMsgConnectAck {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("qyproto: expected CPL ConnectAck (%d), got %d", CPLMsgConnectAck, msgType)
	}

	var ack ConnectAck
	if err := ack.Unmarshal(payload); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("qyproto: decode ConnectAck: %w", err)
	}
	if ack.ErrorMessage != nil && ack.ErrorMessage.ErrorCode != 0 {
		_ = conn.Close()
		return nil, &ack, ack.ErrorMessage
	}

	return &ControlClient{conn: conn}, &ack, nil
}

// SendHeartbeat writes an empty CPL heartbeat frame.
func (c *ControlClient) SendHeartbeat() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return WriteCPLFrame(c.conn, CPLMsgHeartbeat, nil)
}

// ReadFrame reads, validates, and decrypts the next CPL frame from the control socket.
func (c *ControlClient) ReadFrame() (byte, []byte, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	return ReadCPLFrame(c.conn)
}

// SetReadDeadline sets the read deadline on the control socket.
func (c *ControlClient) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

// Disconnect sends a best-effort CPL disconnect frame and closes the socket.
func (c *ControlClient) Disconnect() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = WriteCPLFrame(c.conn, CPLMsgDisconnect, nil)
	return c.conn.Close()
}
