package qyproto

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math/rand"
	"net"
	"testing"
	"time"
)

func TestUDPPacketCodec(t *testing.T) {
	ip := net.IPv4(1, 1, 1, 1)
	payload := []byte("dns-query-bytes")
	pkt, err := EncodeUDPPacket(ip, 53, payload)
	if err != nil {
		t.Fatal(err)
	}
	wantHdr := []byte{0x80, 0x00, 0x35, 1, 1, 1, 1}
	if !bytes.Equal(pkt[:UDPHeaderSize], wantHdr) {
		t.Fatalf("header = %x, want %x", pkt[:UDPHeaderSize], wantHdr)
	}

	gotIP, gotPort, gotPayload, err := DecodeUDPPacket(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if !gotIP.Equal(ip) || gotPort != 53 || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("decoded (%v, %d, %q), want (%v, 53, %q)", gotIP, gotPort, gotPayload, ip, payload)
	}

	if _, _, _, err := DecodeUDPPacket(pkt[:5]); !errors.Is(err, ErrBadUDPHeader) {
		t.Fatalf("expected ErrBadUDPHeader on short pkt, got %v", err)
	}
	bad := append([]byte(nil), pkt...)
	bad[0] = 0x40
	if _, _, _, err := DecodeUDPPacket(bad); !errors.Is(err, ErrBadUDPHeader) {
		t.Fatalf("expected ErrBadUDPHeader on bad tag, got %v", err)
	}
	if _, err := EncodeUDPPacket(net.ParseIP("2001:db8::1"), 53, payload); !errors.Is(err, ErrNotIPv4) {
		t.Fatalf("expected ErrNotIPv4 on IPv6 addr, got %v", err)
	}
}

func TestUDPSessionSendInPlace(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	sess := &UDPSession{conn: cli}
	payload := []byte("fast-combat-pkt")
	buf := make([]byte, UDPHeaderSize+len(payload)+16)
	copy(buf[UDPHeaderSize:], payload)

	if err := sess.SendInPlace([4]byte{47, 84, 144, 164}, 4020, buf, len(payload)); err != nil {
		t.Fatal(err)
	}

	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	rbuf := make([]byte, 128)
	n, _, err := srv.ReadFromUDP(rbuf)
	if err != nil {
		t.Fatal(err)
	}
	dip, dport, got, err := DecodeUDPPacket(rbuf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if !dip.Equal(net.IPv4(47, 84, 144, 164)) || dport != 4020 || !bytes.Equal(got, payload) {
		t.Fatalf("got (%v:%d %q), want (47.84.144.164:4020 %q)", dip, dport, got, payload)
	}
	if err := sess.SendInPlace([4]byte{1, 1, 1, 1}, 53, buf[:4], len(payload)); !errors.Is(err, ErrBadUDPHeader) {
		t.Fatalf("expected ErrBadUDPHeader for short buffer, got %v", err)
	}
}

func TestDialDataUDPRoundTrip(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		// Handshake packet
		n, raddr, err := srv.ReadFromUDP(buf)
		if err != nil {
			errCh <- err
			return
		}
		ver, payload, err := ReadDataFrame(bytes.NewReader(buf[:n]))
		if err != nil || ver != DataVerPlain {
			errCh <- errors.New("expected DataVerPlain UDP handshake")
			return
		}
		var opt DataOption
		if err := opt.Unmarshal(payload); err != nil {
			errCh <- err
			return
		}
		ack := &DataAck{Option: &DataOption{ConnectID: opt.ConnectID, Area: opt.Area, MTU: opt.MTU}}
		ackFrame, err := EncodeDataFrame(DataVerPlain, ack.Marshal())
		if err != nil {
			errCh <- err
			return
		}
		if _, err := srv.WriteToUDP(ackFrame, raddr); err != nil {
			errCh <- err
			return
		}

		// Echo one 7-byte-framed UDP data packet
		n, raddr, err = srv.ReadFromUDP(buf)
		if err != nil {
			errCh <- err
			return
		}
		dstIP, dstPort, data, err := DecodeUDPPacket(buf[:n])
		if err != nil {
			errCh <- err
			return
		}
		if !dstIP.Equal(net.IPv4(1, 1, 1, 1)) || dstPort != 53 || string(data) != "hello-udp" {
			errCh <- errors.New("unexpected UDP data payload")
			return
		}
		reply, err := EncodeUDPPacket(dstIP, dstPort, []byte("udp-reply"))
		if err != nil {
			errCh <- err
			return
		}
		_, err = srv.WriteToUDP(reply, raddr)
		errCh <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	sess, ack, err := DialDataUDP(ctx, srv.LocalAddr().String(), &DataOption{
		ConnectID: "udp-sess",
		Token:     "tok",
		MTU:       1300,
		Area:      "sg",
	})
	if err != nil {
		t.Fatalf("DialDataUDP failed: %v", err)
	}
	defer sess.Close()
	if ack.Option == nil || ack.Option.ConnectID != "udp-sess" || ack.Option.Area != "sg" {
		t.Fatalf("unexpected UDP DataAck: %+v", ack)
	}

	if err := sess.Send(net.IPv4(1, 1, 1, 1), 53, []byte("hello-udp")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	_ = sess.SetReadDeadline(time.Now().Add(time.Second))
	gotIP, gotPort, gotData, err := sess.Recv(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !gotIP.Equal(net.IPv4(1, 1, 1, 1)) || gotPort != 53 || string(gotData) != "udp-reply" {
		t.Fatalf("got (%v, %d, %q)", gotIP, gotPort, gotData)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
}

func TestKCPLoopbackAndLossRecovery(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	var toB, toA [][]byte
	const conv = 0x12345678

	a := NewKCP(conv, func(pkt []byte) {
		if rng.Intn(100) < 15 {
			return // 15% simulated drop
		}
		toB = append(toB, append([]byte(nil), pkt...))
	})
	b := NewKCP(conv, func(pkt []byte) {
		if rng.Intn(100) < 15 {
			return // 15% simulated drop
		}
		toA = append(toA, append([]byte(nil), pkt...))
	})
	a.NoDelay(1, 10, 2, 1)
	b.NoDelay(1, 10, 2, 1)
	a.WndSize(128, 128)
	b.WndSize(128, 128)
	a.SetMTU(1300)
	b.SetMTU(1300)

	const totalBytes = 32 * 1024
	const chunkSize = 1024
	want := make([]byte, totalBytes)
	for i := range want {
		want[i] = byte(i*17 + 3)
	}
	for off := 0; off < totalBytes; off += chunkSize {
		if rc := a.Send(want[off : off+chunkSize]); rc != 0 {
			t.Fatalf("Send failed at %d: %d", off, rc)
		}
	}

	var got []byte
	recvBuf := make([]byte, 4096)
	var now uint32 = 1000
	for step := 0; step < 2000 && len(got) < totalBytes; step++ {
		now += 10
		a.Update(now)
		b.Update(now)

		// Deliver packets with simulated ~10ms latency (next tick).
		inB := toB
		toB = nil
		for _, p := range inB {
			b.Input(p)
		}
		inA := toA
		toA = nil
		for _, p := range inA {
			a.Input(p)
		}

		for {
			n := b.Recv(recvBuf)
			if n < 0 {
				break
			}
			got = append(got, recvBuf[:n]...)
		}
	}
	// Run a few more ticks so final ACKs reach A and SRTT updates.
	for step := 0; step < 20; step++ {
		now += 10
		a.Update(now)
		b.Update(now)
		inA := toA
		toA = nil
		for _, p := range inA {
			a.Input(p)
		}
	}

	if !bytes.Equal(got, want) {
		t.Fatalf("KCP transfer mismatch: got %d bytes, want %d bytes", len(got), len(want))
	}
	if a.SRTT() <= 0 {
		t.Fatalf("expected positive SRTT after ACKed transfer, got %v", a.SRTT())
	}
}

func TestMultiLinkPoolFailover(t *testing.T) {
	startMockControl := func(nodeID uint32, connectID string, hbDelay time.Duration, ackHB bool) (string, *LinkSession, func()) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					mt, _, err := ReadCPLFrame(c)
					if err != nil || mt != CPLMsgConnect {
						return
					}
					ack := &ConnectAck{
						Type:      3,
						NodeID:    nodeID,
						ConnectID: connectID,
						ConfigInfo: &ConfigInfo{
							MTU:               1300,
							HeartbeatInterval: 1,
							HeartbeatMaxTimes: 2,
							DataToken:         "tok-" + connectID,
						},
					}
					if err := WriteCPLFrame(c, CPLMsgConnectAck, ack.Marshal()); err != nil {
						return
					}
					for {
						select {
						case <-stop:
							return
						default:
						}
						t2, _, err := ReadCPLFrame(c)
						if err != nil {
							return
						}
						if t2 == CPLMsgHeartbeat && ackHB {
							if hbDelay > 0 {
								time.Sleep(hbDelay)
							}
							_ = WriteCPLFrame(c, CPLMsgHeartbeatAck, nil)
						} else if t2 == CPLMsgDisconnect {
							return
						}
					}
				}(conn)
			}
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cc, ack, err := DialControl(ctx, ln.Addr().String(), &Connect{Type: 1, Version: "1"})
		if err != nil {
			t.Fatal(err)
		}
		ls := NewLinkSession(ln.Addr().String(), cc, ack)
		return ln.Addr().String(), ls, func() {
			close(stop)
			_ = ln.Close()
		}
	}

	_, primary, closePrimary := startMockControl(1, "primary", 5*time.Millisecond, true)
	defer closePrimary()
	_, backup, closeBackup := startMockControl(2, "backup", 40*time.Millisecond, true)
	defer closeBackup()

	pool := NewMultiLinkPool(primary, backup)
	defer pool.Close()

	// Send initial heartbeats so RTT is measured on both links.
	primary.SendHeartbeatNow()
	backup.SendHeartbeatNow()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if primary.Metrics().RTT > 0 && backup.Metrics().RTT > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if active := pool.ActiveLink(); active == nil || active.Ack().ConnectID != "primary" {
		t.Fatalf("expected primary as active link initially, got %+v", active)
	}

	// Simulate primary failure by closing it.
	_ = primary.Close()
	if active := pool.ActiveLink(); active == nil || active.Ack().ConnectID != "backup" {
		t.Fatalf("expected failover to backup after primary close, got %+v", active)
	}
}

func TestLinkSessionWorkingPortCache(t *testing.T) {
	ls := NewLinkSession("127.0.0.1:4201", nil, &ConnectAck{
		ConnectID: "cache-test",
		ConfigInfo: &ConfigInfo{
			TCPDataPorts: []uint32{4201, 4465, 17270},
			UDPDataPorts: []uint32{1215, 5633, 15659},
		},
	})
	// Before caching, non-control ports come before controlPort 4201.
	gotTCP := ls.PreferredTCPPorts()
	if len(gotTCP) != 3 || gotTCP[0] != 4465 || gotTCP[2] != 4201 {
		t.Fatalf("initial PreferredTCPPorts = %v, want [4465 17270 4201]", gotTCP)
	}

	ls.RecordWorkingTCP(17270, true)
	gotTCP = ls.PreferredTCPPorts()
	if gotTCP[0] != 17270 || gotTCP[2] != 4201 {
		t.Fatalf("cached PreferredTCPPorts = %v, want 17270 first and 4201 last", gotTCP)
	}
	port, useTLS, ok := ls.WorkingTCP()
	if !ok || port != 17270 || !useTLS {
		t.Fatalf("WorkingTCP = (%d, %v, %v), want (17270, true, true)", port, useTLS, ok)
	}

	ls.RecordWorkingUDP(15659)
	gotUDP := ls.PreferredUDPPorts()
	if len(gotUDP) != 3 || gotUDP[0] != 15659 {
		t.Fatalf("cached PreferredUDPPorts = %v, want 15659 first", gotUDP)
	}
}

func TestMultiLinkPoolReplaceLinks(t *testing.T) {
	oldLS := NewLinkSession("127.0.0.1:4201", nil, &ConnectAck{ConnectID: "old"})
	newLS := NewLinkSession("127.0.0.1:4202", nil, &ConnectAck{ConnectID: "new"})

	pool := NewMultiLinkPool(oldLS)
	defer pool.Close()

	pool.ReplaceLinks(newLS)
	if oldLS.Metrics().State != LinkDown {
		t.Fatalf("expected old link state LinkDown after ReplaceLinks, got %v", oldLS.Metrics().State)
	}
	active := pool.ActiveLink()
	if active == nil || active.Ack().ConnectID != "new" {
		t.Fatalf("expected active link 'new' after ReplaceLinks, got %+v", active)
	}
}

func TestKCPAdaptiveLossDuplication(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	lossPct := 15
	var toB, toA [][]byte
	const conv = 0x51525354

	a := NewKCP(conv, func(pkt []byte) {
		if rng.Intn(100) < lossPct {
			return
		}
		toB = append(toB, append([]byte(nil), pkt...))
	})
	b := NewKCP(conv, func(pkt []byte) {
		if rng.Intn(100) < lossPct {
			return
		}
		toA = append(toA, append([]byte(nil), pkt...))
	})
	a.NoDelay(1, 10, 2, 1)
	b.NoDelay(1, 10, 2, 1)
	a.WndSize(128, 128)
	b.WndSize(128, 128)
	a.SetMTU(1300)
	b.SetMTU(1300)

	if a.DupCount() != 1 {
		t.Fatalf("initial DupCount = %d, want 1", a.DupCount())
	}

	var now uint32 = 1000
	step := func(ticks int) {
		buf := make([]byte, 2048)
		for i := 0; i < ticks; i++ {
			now += 10
			a.Update(now)
			b.Update(now)
			inB := toB
			toB = nil
			for _, p := range inB {
				b.Input(p)
			}
			inA := toA
			toA = nil
			for _, p := range inA {
				a.Input(p)
			}
			for b.Recv(buf) >= 0 {
			}
		}
	}

	// Send under 15% packet loss across >1s window -> should escalate dupCount to 2.
	payload := make([]byte, 256)
	for i := 0; i < 40; i++ {
		_ = a.Send(payload)
		step(4)
	}
	step(40)
	if a.DupCount() != 2 {
		t.Fatalf("expected DupCount=2 under 15%% loss, got %d", a.DupCount())
	}

	// Drop loss to 0% and send across >1s window -> should recover dupCount to 1.
	lossPct = 0
	for i := 0; i < 40; i++ {
		_ = a.Send(payload)
		step(4)
	}
	step(40)
	if a.DupCount() != 1 {
		t.Fatalf("expected DupCount=1 after recovery to 0%% loss, got %d", a.DupCount())
	}
}

func TestLinkSessionProbeHeartbeat(t *testing.T) {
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
		mt, _, err := ReadCPLFrame(conn)
		if err != nil || mt != CPLMsgConnect {
			return
		}
		ack := &ConnectAck{Type: 3, NodeID: 1, ConnectID: "hb-probe"}
		_ = WriteCPLFrame(conn, CPLMsgConnectAck, ack.Marshal())
		for {
			t2, _, err := ReadCPLFrame(conn)
			if err != nil || t2 == CPLMsgDisconnect {
				return
			}
			if t2 == CPLMsgHeartbeat {
				time.Sleep(10 * time.Millisecond)
				_ = WriteCPLFrame(conn, CPLMsgHeartbeatAck, nil)
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cc, ack, err := DialControl(ctx, ln.Addr().String(), &Connect{Type: 1, Version: "1"})
	if err != nil {
		t.Fatal(err)
	}
	ls := NewLinkSession(ln.Addr().String(), cc, ack)
	defer ls.Close()

	rtt, err := ls.ProbeHeartbeat(ctx)
	if err != nil {
		t.Fatalf("ProbeHeartbeat failed: %v", err)
	}
	if rtt < 8*time.Millisecond {
		t.Fatalf("ProbeHeartbeat rtt = %v, want >= 8ms", rtt)
	}
}

func TestDataOptionKCPAndDstProtoRoundTrip(t *testing.T) {
	orig := DataOption{
		ConnectID:              "cid-1",
		KCP:                    true,
		KCPFully:               true,
		KCPConv:                0xc0f3ab61,
		KCPTunnelExtend:        true,
		DstProtoType:           2,
		MultiLinkDataSessionID: 42,
	}
	raw := orig.Marshal()
	var got DataOption
	if err := got.Unmarshal(raw); err != nil {
		t.Fatalf("DataOption.Unmarshal failed: %v", err)
	}
	if !got.KCPTunnelExtend || got.DstProtoType != 2 || !got.KCPFully || got.KCPConv != orig.KCPConv || got.MultiLinkDataSessionID != 42 {
		t.Fatalf("round-trip mismatch: got=%+v want=%+v", got, orig)
	}
}

func TestKCPHeader26ByteLenWithXmitCounter(t *testing.T) {
	// Live wire packet layout from arm64 1.36.1 relay:
	// [0:4]=conv LE, [4:6]=stream_id LE, [6]=cmd(81), [7]=frg, [8:10]=wnd LE,
	// [10:14]=ts LE, [14:18]=sn LE, [18:22]=una LE, [22:24]=len LE, [24:26]=xmit BE.
	const conv uint32 = 0x61abf3c0
	payload := append([]byte{kcpMultiLinkTag, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, []byte("HTTP/1.1 404 Not Found\r\n")...)
	pkt := make([]byte, kcpOverhead+len(payload))
	binary.LittleEndian.PutUint32(pkt[0:4], conv)
	binary.LittleEndian.PutUint16(pkt[4:6], 0)
	pkt[6] = kcpCmdPush
	pkt[7] = 0
	binary.LittleEndian.PutUint16(pkt[8:10], 1024)
	binary.LittleEndian.PutUint32(pkt[10:14], 12345)
	binary.LittleEndian.PutUint32(pkt[14:18], 0)
	binary.LittleEndian.PutUint32(pkt[18:22], 1)
	binary.LittleEndian.PutUint16(pkt[22:24], uint16(len(payload)))
	binary.BigEndian.PutUint16(pkt[24:26], 2) // non-zero resend counter must not corrupt len
	copy(pkt[kcpOverhead:], payload)

	k := NewKCP(conv, func([]byte) {})
	if rc := k.Input(pkt); rc != 0 {
		t.Fatalf("KCP.Input returned %d, want 0", rc)
	}
	sz := k.PeekSize()
	if sz != len(payload) {
		t.Fatalf("PeekSize = %d, want %d", sz, len(payload))
	}
	got := make([]byte, sz)
	if n := k.Recv(got); n != len(payload) {
		t.Fatalf("Recv = %d, want %d", n, len(payload))
	}
	if string(got) != string(payload) {
		t.Fatalf("Recv payload mismatch: got=%q want=%q", got, payload)
	}
}
