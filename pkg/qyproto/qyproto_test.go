package qyproto

import (
	"bytes"
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"
)

func TestCPLAESRoundTrip(t *testing.T) {
	for _, n := range []int{1, 15, 16, 17, 100} {
		plain := make([]byte, n)
		for i := range plain {
			plain[i] = byte(i*3 + 7)
		}
		enc, err := EncryptCPLPayload(plain)
		if err != nil {
			t.Fatalf("len=%d encrypt failed: %v", n, err)
		}
		if len(enc)%16 != 0 {
			t.Fatalf("len=%d ciphertext length %d not block-aligned", n, len(enc))
		}
		if bytes.Equal(enc[:n], plain) {
			t.Fatalf("len=%d ciphertext unexpectedly matched plaintext", n)
		}
		dec, err := DecryptCPLPayload(enc)
		if err != nil {
			t.Fatalf("len=%d decrypt failed: %v", n, err)
		}
		if !bytes.Equal(dec, plain) {
			t.Fatalf("len=%d round-trip mismatch", n)
		}
	}

	if _, err := DecryptCPLPayload(nil); !errors.Is(err, ErrBadCPLPadding) {
		t.Fatalf("expected ErrBadCPLPadding for empty ciphertext, got %v", err)
	}
	if _, err := DecryptCPLPayload([]byte{1, 2, 3}); !errors.Is(err, ErrBadCPLPadding) {
		t.Fatalf("expected ErrBadCPLPadding for unaligned ciphertext, got %v", err)
	}
	badPad := make([]byte, 16)
	if _, err := DecryptCPLPayload(badPad); !errors.Is(err, ErrBadCPLPadding) {
		t.Fatalf("expected ErrBadCPLPadding for invalid PKCS#7 padding, got %v", err)
	}
}

func TestCPLFrameRoundTripAndErrors(t *testing.T) {
	payload := []byte("hello-cpl")
	frame, err := EncodeCPLFrame(CPLMsgConnect, payload)
	if err != nil {
		t.Fatal(err)
	}
	// PKCS#7-padded AES-128-CBC ciphertext for 9 bytes is 16 bytes.
	wantHdr := []byte{0xBC, 0xB0, CPLMsgConnect, 0x03, 0x00, 16}
	if !bytes.Equal(frame[:CPLHeaderSize], wantHdr) {
		t.Fatalf("header = %x, want %x", frame[:CPLHeaderSize], wantHdr)
	}
	if bytes.Equal(frame[CPLHeaderSize:], payload) {
		t.Fatal("expected CPL v3 wire payload to be encrypted")
	}

	gotType, gotPayload, err := ReadCPLFrame(bytes.NewReader(frame))
	if err != nil {
		t.Fatal(err)
	}
	if gotType != CPLMsgConnect || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("got (%d, %q), want (%d, %q)", gotType, gotPayload, CPLMsgConnect, payload)
	}

	// Empty payloads (e.g. heartbeat/disconnect) must not be encrypted.
	hbFrame, err := EncodeCPLFrame(CPLMsgHeartbeat, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantHB := []byte{0xBC, 0xB0, CPLMsgHeartbeat, 0x03, 0x00, 0x00}
	if !bytes.Equal(hbFrame, wantHB) {
		t.Fatalf("heartbeat frame = %x, want %x", hbFrame, wantHB)
	}
	hbType, hbPayload, err := ReadCPLFrame(bytes.NewReader(hbFrame))
	if err != nil || hbType != CPLMsgHeartbeat || len(hbPayload) != 0 {
		t.Fatalf("heartbeat read = (%d, %x, %v)", hbType, hbPayload, err)
	}

	badMagic := append([]byte(nil), frame...)
	badMagic[0] = 0xAA
	if _, _, err := ReadCPLFrame(bytes.NewReader(badMagic)); !errors.Is(err, ErrBadCPLMagic) {
		t.Fatalf("expected ErrBadCPLMagic, got %v", err)
	}

	// Unencrypted CPL v1/v2 control frames (e.g. HeartbeatAck) must be accepted cleanly.
	hbV1 := []byte{0xBC, 0xB0, CPLMsgHeartbeatAck, 0x01, 0x00, 0x00}
	if t1, p1, err := ReadCPLFrame(bytes.NewReader(hbV1)); err != nil || t1 != CPLMsgHeartbeatAck || len(p1) != 0 {
		t.Fatalf("v1 heartbeat ack read = (%d, %x, %v)", t1, p1, err)
	}
	v1Plain := []byte{0xBC, 0xB0, CPLMsgPush, 0x02, 0x00, 0x03, 'a', 'b', 'c'}
	if t2, p2, err := ReadCPLFrame(bytes.NewReader(v1Plain)); err != nil || t2 != CPLMsgPush || string(p2) != "abc" {
		t.Fatalf("v2 plain frame read = (%d, %q, %v)", t2, p2, err)
	}

	badVer := append([]byte(nil), frame...)
	badVer[3] = 0x09
	if _, _, err := ReadCPLFrame(bytes.NewReader(badVer)); !errors.Is(err, ErrBadCPLVersion) {
		t.Fatalf("expected ErrBadCPLVersion, got %v", err)
	}

	if _, _, err := ReadCPLFrame(bytes.NewReader(frame[:3])); err == nil {
		t.Fatal("expected error on truncated header")
	}
	if _, _, err := ReadCPLFrame(bytes.NewReader(frame[:len(frame)-2])); err == nil {
		t.Fatal("expected error on truncated payload")
	}
}

func TestControlMessagesRoundTrip(t *testing.T) {
	in := &Connect{
		Type:     1,
		Version:  "2.4.3",
		AuthType: 2,
		UserInfo: &UserInfo{
			Username:   "user@example.com",
			Password:   "secret",
			GameID:     "54758",
			AreaID:     45983,
			ClientMode: "1",
		},
		ClientInfo: &ClientInfo{
			Type:    20,
			Version: "2.4.3",
			NodeID:  42,
		},
		ConnectInfo: &ConnectInfo{
			ConnectID:            "conn-1",
			CleanStart:           true,
			ServiceAbility:       0x123456789,
			TCPMaxConnections:    256,
			UDPMaxConnections:    512,
			ConnectionIdleTimeoutTCP: 60,
		},
		NodeList: &NodeList{
			HopInfo: []NodeInfo{
				{IP: "216.133.159.134", Port: 3363, Protocol: 1, Index: 0, BackupTCPPorts: []uint32{3364}, BackupUDPPorts: []uint32{15659}},
				{IP: "43.156.239.188", Port: 22841, Protocol: 2, Index: 1},
			},
		},
	}

	var out Connect
	if err := out.Unmarshal(in.Marshal()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(&out, in) {
		t.Fatalf("Connect round-trip mismatch:\ngot:  %+v\nwant: %+v", out, in)
	}

	// Verify ConfigInfo accepts both packed and unpacked repeated uint32 ports.
	cfgPacked := &ConfigInfo{
		MTU:               1500,
		TCPDataPorts:      []uint32{3363, 3364},
		UDPDataPorts:      []uint32{15659, 22059},
		FakeTCPDataPorts:  []uint32{443},
		DataToken:         "dtok",
		AuthToken:         "atok",
		HeartbeatInterval: 10,
		HeartbeatMaxTimes: 3,
		ServiceAbility:    99,
	}
	var cfgOut ConfigInfo
	if err := cfgOut.Unmarshal(cfgPacked.Marshal()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(&cfgOut, cfgPacked) {
		t.Fatalf("ConfigInfo packed round-trip mismatch:\ngot:  %+v\nwant: %+v", cfgOut, cfgPacked)
	}

	var unpacked []byte
	unpacked = appendUint32Field(unpacked, 2, 3363)
	unpacked = appendUint32Field(unpacked, 2, 3364)
	unpacked = appendUint32Field(unpacked, 3, 15659)
	var cfgUnpacked ConfigInfo
	if err := cfgUnpacked.Unmarshal(unpacked); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfgUnpacked.TCPDataPorts, []uint32{3363, 3364}) || !reflect.DeepEqual(cfgUnpacked.UDPDataPorts, []uint32{15659}) {
		t.Fatalf("ConfigInfo unpacked decode mismatch: %+v", cfgUnpacked)
	}
}

func TestDataMessagesRoundTrip(t *testing.T) {
	ackIn := &DataAck{
		Error: &DataError{
			Code:        7,
			Msg:         "denied",
			ConnErrCode: 2,
			DstIP:       "47.84.153.123",
			DstPort:     4070,
		},
		Option: &DataOption{
			ConnectID:              "conn-1",
			Token:                  "dtok",
			DstIP:                  "47.84.153.123",
			DstPort:                4070,
			Confuse:                []byte{0x01, 0x02, 0x03},
			MTU:                    1500,
			Area:                   "sg",
			MultiLinkDataSessionID: 9,
			KCPFully:               true,
			KCPConv:                123456,
			KCP:                    true,
			TCPOverUDP:             true,
			UDPTunnelOverKCP:       true,
		},
	}

	var ackOut DataAck
	if err := ackOut.Unmarshal(ackIn.Marshal()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(&ackOut, ackIn) {
		t.Fatalf("DataAck round-trip mismatch:\ngot:  %+v\nwant: %+v", ackOut, ackIn)
	}
}

func TestDialControlHandshakeAndError(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotHB := make(chan bool, 1)
	gotDisc := make(chan bool, 1)
	rejectNext := false

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			msgType, payload, err := ReadCPLFrame(conn)
			if err != nil || msgType != CPLMsgConnect {
				_ = conn.Close()
				continue
			}
			var req Connect
			_ = req.Unmarshal(payload)
			ack := &ConnectAck{
				Type:      1,
				NodeID:    77,
				ConnectID: "sess-1",
				ConfigInfo: &ConfigInfo{
					MTU:          1500,
					TCPDataPorts: []uint32{3363},
					UDPDataPorts: []uint32{15659},
					DataToken:    "tok-data",
					AuthToken:    "tok-auth",
				},
			}
			if rejectNext {
				ack.ErrorMessage = &ErrorMessage{ErrorCode: 401, ErrorMsg: "bad auth"}
			}
			_ = WriteCPLFrame(conn, CPLMsgConnectAck, ack.Marshal())
			for {
				t2, _, err := ReadCPLFrame(conn)
				if err != nil {
					break
				}
				if t2 == CPLMsgHeartbeat {
					gotHB <- true
				} else if t2 == CPLMsgDisconnect {
					gotDisc <- true
					break
				}
			}
			_ = conn.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	cc, ack, err := DialControl(ctx, ln.Addr().String(), &Connect{Type: 1, Version: "2.4.3"})
	if err != nil {
		t.Fatalf("DialControl failed: %v", err)
	}
	if ack.NodeID != 77 || ack.ConfigInfo == nil || ack.ConfigInfo.DataToken != "tok-data" {
		t.Fatalf("unexpected ack: %+v", ack)
	}
	if err := cc.SendHeartbeat(); err != nil {
		t.Fatal(err)
	}
	if err := cc.Disconnect(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-gotHB:
	case <-time.After(time.Second):
		t.Fatal("server did not receive heartbeat")
	}
	select {
	case <-gotDisc:
	case <-time.After(time.Second):
		t.Fatal("server did not receive disconnect")
	}

	rejectNext = true
	_, _, err = DialControl(ctx, ln.Addr().String(), &Connect{Type: 1})
	var em *ErrorMessage
	if !errors.As(err, &em) || em.ErrorCode != 401 {
		t.Fatalf("expected ErrorMessage 401, got %v", err)
	}
}

func TestDataFramePlainAndXORRoundTrip(t *testing.T) {
	plain := []byte("0123456789abcdef-data-option-payload")
	frame, err := EncodeDataFrame(DataVerXOR7, plain)
	if err != nil {
		t.Fatal(err)
	}
	wantHdr := []byte{0x00, 0xAE, 0xDB, DataVerXOR7, byte(len(plain) >> 8), byte(len(plain))}
	if !bytes.Equal(frame[:DataHeaderSize], wantHdr) {
		t.Fatalf("header = %x, want %x", frame[:DataHeaderSize], wantHdr)
	}
	if bytes.Equal(frame[DataHeaderSize:], plain) {
		t.Fatal("expected XOR7 wire payload to differ from plaintext")
	}

	ver, got, err := ReadDataFrame(bytes.NewReader(frame))
	if err != nil {
		t.Fatal(err)
	}
	if ver != DataVerXOR7 || !bytes.Equal(got, plain) {
		t.Fatalf("got (%d, %q), want (%d, %q)", ver, got, DataVerXOR7, plain)
	}

	plainFrame, err := EncodeDataFrame(DataVerPlain, plain)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plainFrame[DataHeaderSize:], plain) {
		t.Fatal("expected plain wire payload to match plaintext")
	}
	ver, got, err = ReadDataFrame(bytes.NewReader(plainFrame))
	if err != nil || ver != DataVerPlain || !bytes.Equal(got, plain) {
		t.Fatalf("plain round-trip failed: ver=%d err=%v", ver, err)
	}

	bad := append([]byte(nil), frame...)
	bad[1] = 0x00
	if _, _, err := ReadDataFrame(bytes.NewReader(bad)); !errors.Is(err, ErrBadDataMagic) {
		t.Fatalf("expected ErrBadDataMagic, got %v", err)
	}
}

func TestDialDataTCPRoundTrip(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		ver, payload, err := ReadDataFrame(conn)
		if err != nil || ver != DataVerXOR7 {
			return
		}
		var opt DataOption
		if err := opt.Unmarshal(payload); err != nil {
			return
		}
		ack := &DataAck{Option: &DataOption{ConnectID: opt.ConnectID, DstIP: opt.DstIP, DstPort: opt.DstPort}}
		if err := WriteDataFrame(conn, DataVerPlain, ack.Marshal()); err != nil {
			return
		}
		var echo [4]byte
		if _, err := conn.Read(echo[:]); err == nil {
			_, _ = conn.Write(echo[:])
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, ack, err := DialDataTCP(ctx, ln.Addr().String(), &DataOption{
		ConnectID: "sess-1",
		Token:     "tok-data",
		DstIP:     "47.84.153.123",
		DstPort:   4070,
		MTU:       1500,
		Area:      "sg",
	})
	if err != nil {
		t.Fatalf("DialDataTCP failed: %v", err)
	}
	defer conn.Close()
	if ack.Option == nil || ack.Option.ConnectID != "sess-1" || ack.Option.DstPort != 4070 {
		t.Fatalf("unexpected DataAck: %+v", ack)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var buf [4]byte
	if _, err := conn.Read(buf[:]); err != nil || string(buf[:]) != "ping" {
		t.Fatalf("echo failed: %q err=%v", buf[:], err)
	}
}

func TestDialDataConnPlainPipe(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()

	errCh := make(chan error, 1)
	go func() {
		ver, payload, err := ReadDataFrame(serverConn)
		if err != nil {
			errCh <- err
			return
		}
		if ver != DataVerPlain {
			errCh <- errors.New("expected DataVerPlain")
			return
		}
		var opt DataOption
		if err := opt.Unmarshal(payload); err != nil {
			errCh <- err
			return
		}
		if opt.Area != "sg" || opt.DstIP != "1.1.1.1" || opt.DstPort != 80 {
			errCh <- errors.New("unexpected DataOption fields")
			return
		}
		ack := &DataAck{Option: &DataOption{ConnectID: opt.ConnectID, DstIP: opt.DstIP, DstPort: opt.DstPort, MTU: opt.MTU}}
		errCh <- WriteDataFrame(serverConn, DataVerPlain, ack.Marshal())
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	gotConn, ack, err := dialDataConn(ctx, clientConn, DataVerPlain, &DataOption{
		ConnectID: "sess-tls",
		Token:     "tok-data",
		DstIP:     "1.1.1.1",
		DstPort:   80,
		MTU:       1300,
		Area:      "sg",
	})
	if err != nil {
		t.Fatalf("dialDataConn(DataVerPlain) failed: %v", err)
	}
	defer gotConn.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
	if ack.Option == nil || ack.Option.ConnectID != "sess-tls" || ack.Option.MTU != 1300 {
		t.Fatalf("unexpected DataAck: %+v", ack)
	}
}
