package goengine

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/lagofast/lagofast-vpn/pkg/qyproto"
)

func TestBuildNFTRulesScopedAndUnscoped(t *testing.T) {
	scoped := BuildNFTRules(RedirectConfig{
		TCPPort:    18080,
		UDPPort:    18081,
		BypassMark: 0x4c46,
		CgroupPath: "lagofast.slice",
		CIDRs:      []string{"47.84.0.0/16", "invalid-cidr"},
		ExcludeIPs: []string{"216.133.159.134"},
	})
	for _, want := range []string{
		"table inet lagofast_go",
		"meta mark 0x4c46 return",
		"216.133.159.134",
		`socket cgroupv2 level 1 "lagofast.slice"`,
		"47.84.0.0/16",
		"redirect to :18080",
		"chain output_tcp_reset_leaked",
		"ct status & dnat == 0 reject with tcp reset",
		"tproxy ip to 127.0.0.1:18081 accept",
	} {
		if !strings.Contains(scoped, want) {
			t.Fatalf("scoped rules missing %q:\n%s", want, scoped)
		}
	}
	if strings.Contains(scoped, "invalid-cidr") {
		t.Fatalf("invalid CIDR should be filtered out:\n%s", scoped)
	}

	unscoped := BuildNFTRules(RedirectConfig{TCPPort: 19000, UDPPort: 19001})
	if strings.Contains(unscoped, "cgroupv2") {
		t.Fatalf("unscoped rules should not contain cgroupv2 match:\n%s", unscoped)
	}
	if strings.Contains(unscoped, "output_tcp_reset_leaked") {
		t.Fatalf("unscoped rules should not contain output_tcp_reset_leaked:\n%s", unscoped)
	}
	if !strings.Contains(unscoped, "redirect to :19000") || !strings.Contains(unscoped, "tproxy ip to 127.0.0.1:19001") {
		t.Fatalf("unscoped rules missing redirect/tproxy targets:\n%s", unscoped)
	}
}

func TestParseOrigDstCmsg(t *testing.T) {
	var data [16]byte
	binary.LittleEndian.PutUint16(data[0:2], syscall.AF_INET)
	binary.BigEndian.PutUint16(data[2:4], 4070)
	copy(data[4:8], []byte{47, 84, 153, 123})

	hdrSize := int(unsafe.Sizeof(syscall.Cmsghdr{}))
	oob := make([]byte, syscall.CmsgSpace(len(data)))
	hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
	hdr.Level = syscall.IPPROTO_IP
	hdr.Type = ipOrigDstAddr
	hdr.Len = uint64(syscall.CmsgLen(len(data)))
	copy(oob[hdrSize:hdrSize+len(data)], data[:])

	ip, port, err := ParseOrigDstCmsg(oob)
	if err != nil {
		t.Fatal(err)
	}
	if !ip.Equal(net.IPv4(47, 84, 153, 123)) || port != 4070 {
		t.Fatalf("got %v:%d, want 47.84.153.123:4070", ip, port)
	}

	ip4, port4, err := ParseOrigDstCmsg4(oob)
	if err != nil {
		t.Fatal(err)
	}
	if ip4 != ([4]byte{47, 84, 153, 123}) || port4 != 4070 {
		t.Fatalf("ParseOrigDstCmsg4 got %v:%d, want [47 84 153 123]:4070", ip4, port4)
	}
}

func TestEngineStatsZeroValue(t *testing.T) {
	var nilEng *Engine
	if got := nilEng.Stats(); got.ActiveTCP != 0 || got.ActiveUDP != 0 {
		t.Fatalf("nil engine stats = %+v, want zeros", got)
	}
	eng := New(Config{})
	if got := eng.Stats(); got.ActiveTCP != 0 || got.ActiveUDP != 0 {
		t.Fatalf("fresh engine stats = %+v, want zeros", got)
	}
}

type netConnWrapper struct {
	net.Conn
}

func (w netConnWrapper) NetConn() net.Conn { return w.Conn }

func TestUnwrapTCPConn(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		if c, aerr := ln.AcceptTCP(); aerr == nil {
			_ = c.Close()
		}
	}()
	tc, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	<-done

	if got := unwrapTCPConn(tc); got != tc {
		t.Fatalf("direct TCPConn unwrap got %v, want %v", got, tc)
	}
	if got := unwrapTCPConn(netConnWrapper{Conn: tc}); got != tc {
		t.Fatalf("wrapped TCPConn unwrap got %v, want %v", got, tc)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if got := unwrapTCPConn(c1); got != nil {
		t.Fatalf("pipe unwrap got %v, want nil", got)
	}
}

func TestScoreRouteSamples(t *testing.T) {
	// Stable 3-hop route (30ms, tiny jitter) should beat a spiky 2-hop route (27ms median, 55ms spike).
	stableSamples := []time.Duration{
		30 * time.Millisecond,
		30 * time.Millisecond,
		31 * time.Millisecond,
		29 * time.Millisecond,
		30 * time.Millisecond,
	}
	stable, ok := ScoreRouteSamples(stableSamples, 5)
	if !ok {
		t.Fatal("stable samples should pass")
	}
	// Exact math: p50=30, p95=31, jit=(0+0+1+1+0)/5=0.4, loss=0 -> 30 + 0.75*1 + 1.5*0.4 = 31.35
	if stable.P50Ms != 30 || stable.P95Ms != 31 || stable.JitterMs < 0.399 || stable.JitterMs > 0.401 {
		t.Fatalf("unexpected stable stats: %+v", stable)
	}
	if stable.ScoreMs < 31.349 || stable.ScoreMs > 31.351 {
		t.Fatalf("stable ScoreMs = %.3f, want 31.350", stable.ScoreMs)
	}

	spikySamples := []time.Duration{
		26 * time.Millisecond,
		27 * time.Millisecond,
		27 * time.Millisecond,
		28 * time.Millisecond,
		55 * time.Millisecond,
	}
	spiky, ok := ScoreRouteSamples(spikySamples, 5)
	if !ok {
		t.Fatal("spiky samples with 0% loss should pass")
	}
	if stable.ScoreMs >= spiky.ScoreMs {
		t.Fatalf("expected stable 3-hop (%.1f) to beat spiky 2-hop (%.1f)", stable.ScoreMs, spiky.ScoreMs)
	}

	// 1/5 loss (20%) passes with 30.0 penalty; 2/5 loss (40%) is rejected.
	if g, ok := ScoreRouteSamples(stableSamples[:4], 5); !ok || g.LossRate != 0.2 {
		t.Fatalf("20%% loss should pass with LossRate=0.2, got (%+v, %v)", g, ok)
	}
	if _, ok := ScoreRouteSamples(stableSamples[:3], 5); ok {
		t.Fatal("40% loss (>25%) should be rejected")
	}
	if _, ok := ScoreRouteSamples(nil, 5); ok {
		t.Fatal("empty samples should be rejected")
	}
}

func TestPickHTTPKeepAliveProbe(t *testing.T) {
	// Listener that returns Connection: close (must be skipped).
	closeLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closeLn.Close()
	closePort := strconv.Itoa(closeLn.Addr().(*net.TCPAddr).Port)
	go func() {
		for {
			c, err := closeLn.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n"))
			_ = c.Close()
		}
	}()

	// Listener that returns keep-alive (must be selected).
	okLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer okLn.Close()
	okPort := strconv.Itoa(okLn.Addr().(*net.TCPAddr).Port)
	go func() {
		for {
			c, err := okLn.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 404 Not Found\r\nConnection: keep-alive\r\n\r\n"))
			_ = c.Close()
		}
	}()

	// Public-only wrapper must skip loopback and private IPs.
	if got := PickHTTPKeepAliveProbe(context.Background(), []string{"127.0.0.1", "10.0.0.1", "192.168.1.1"}); got != "" {
		t.Fatalf("expected empty for private/loopback IPs, got %q", got)
	}
	if got := pickHTTPKeepAliveProbePort(context.Background(), []string{"127.0.0.1"}, closePort, true); got != "" {
		t.Fatalf("expected Connection: close server to be rejected, got %q", got)
	}
	want := "127.0.0.1:" + okPort
	if got := pickHTTPKeepAliveProbePort(context.Background(), []string{"127.0.0.1"}, okPort, true); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPickGameProbeTLSAndTCPFallback(t *testing.T) {
	// HTTPS keep-alive probe succeeds on local TLS server.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer tlsSrv.Close()
	tlsHost, tlsPort, err := net.SplitHostPort(strings.TrimPrefix(tlsSrv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	if got := pickProbeWithMode(context.Background(), []string{tlsHost}, tlsPort, probeModeHTTPS, true); got != net.JoinHostPort(tlsHost, tlsPort) {
		t.Fatalf("HTTPS keep-alive probe got %q, want %s:%s", got, tlsHost, tlsPort)
	}

	// Plain TCP listener rejects TLS but passes TCP-connect fallback.
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()
	rawPort := strconv.Itoa(rawLn.Addr().(*net.TCPAddr).Port)
	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if got := pickProbeWithMode(context.Background(), []string{"127.0.0.1"}, rawPort, probeModeHTTPS, true); got != "" {
		t.Fatalf("HTTPS probe should fail on raw TCP listener, got %q", got)
	}
	if got := pickProbeWithMode(context.Background(), []string{"127.0.0.1"}, rawPort, probeModeTCP, true); got != "127.0.0.1:"+rawPort {
		t.Fatalf("TCP fallback probe got %q, want 127.0.0.1:%s", got, rawPort)
	}

	// PickGameProbe must return "" (never fall back to 1.1.1.1:80) when no public candidate is given.
	if got := PickGameProbe(context.Background(), []string{"127.0.0.1", "10.0.0.1"}); got != "" {
		t.Fatalf("PickGameProbe returned %q, want empty string", got)
	}
}

func TestCombineRouteGrades(t *testing.T) {
	base := RouteGrade{P50Ms: 35, P95Ms: 36, JitterMs: 0.4, ScoreMs: 37.3}
	cleanUDP := RouteGrade{P50Ms: 10, P95Ms: 10.5, JitterMs: 0.2, LossRate: 0}
	spikyUDP := RouteGrade{P50Ms: 10, P95Ms: 30, JitterMs: 8.0, LossRate: 0.1}

	sClean := CombineRouteGrades(base, cleanUDP, true)
	sSpiky := CombineRouteGrades(base, spikyUDP, true)
	sBroken := CombineRouteGrades(base, RouteGrade{}, false)

	if sClean >= sSpiky {
		t.Fatalf("expected clean UDP score (%.1f) < spiky UDP score (%.1f)", sClean, sSpiky)
	}
	if sBroken != base.ScoreMs+50.0 {
		t.Fatalf("broken UDP score = %.1f, want %.1f", sBroken, base.ScoreMs+50.0)
	}

	// Regression from 12:39 live grading: fast 35.5ms SG route with a mild 5ms tail blip
	// must beat a flat 48.3ms HCMC route, while a severely spiky/lossy 35ms route still loses.
	sgPrimary, ok := ScoreRouteSamples([]time.Duration{
		35000 * time.Microsecond,
		35200 * time.Microsecond,
		35500 * time.Microsecond,
		35500 * time.Microsecond,
		35600 * time.Microsecond,
		35800 * time.Microsecond,
		36000 * time.Microsecond,
		40700 * time.Microsecond,
	}, 8)
	if !ok {
		t.Fatal("sgPrimary should pass")
	}
	hcmcPrimary, ok := ScoreRouteSamples([]time.Duration{
		48000 * time.Microsecond,
		48100 * time.Microsecond,
		48200 * time.Microsecond,
		48300 * time.Microsecond,
		48300 * time.Microsecond,
		48400 * time.Microsecond,
		48600 * time.Microsecond,
		49400 * time.Microsecond,
	}, 8)
	if !ok {
		t.Fatal("hcmcPrimary should pass")
	}
	sgScore := CombineRouteGrades(sgPrimary, RouteGrade{P50Ms: 31.3, P95Ms: 36.3, JitterMs: 1.5, LossRate: 0}, true)
	hcmcScore := CombineRouteGrades(hcmcPrimary, RouteGrade{P50Ms: 9.2, P95Ms: 9.5, JitterMs: 0.1, LossRate: 0}, true)
	if sgScore >= hcmcScore {
		t.Fatalf("expected SG 35.5ms route (%.2f) to beat HCMC 48.3ms route (%.2f)", sgScore, hcmcScore)
	}
	lossySG := CombineRouteGrades(sgPrimary, spikyUDP, true)
	if lossySG <= hcmcScore {
		t.Fatalf("expected severely spiky/lossy SG route (%.2f) to lose to flat HCMC route (%.2f)", lossySG, hcmcScore)
	}
}

func TestPickGameProbesOrder(t *testing.T) {
	// Two local listeners: one returns keep-alive, one returns close.
	okLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer okLn.Close()
	okPort := strconv.Itoa(okLn.Addr().(*net.TCPAddr).Port)
	go func() {
		for {
			c, err := okLn.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\n"))
			_ = c.Close()
		}
	}()

	got := pickAllProbesWithMode(context.Background(), []string{"127.0.0.1", "127.0.0.1"}, okPort, probeModeHTTP, true)
	if len(got) != 1 || got[0] != "127.0.0.1:"+okPort {
		t.Fatalf("expected deduplicated [127.0.0.1:%s], got %v", okPort, got)
	}
}

func TestEngineServeTCPConnMock(t *testing.T) {
	// Mock DataTCP echo relay.
	dataLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dataLn.Close()
	dataPort := dataLn.Addr().(*net.TCPAddr).Port

	go func() {
		conn, err := dataLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, payload, err := qyproto.ReadDataFrame(conn)
		if err != nil {
			return
		}
		var opt qyproto.DataOption
		if err := opt.Unmarshal(payload); err != nil {
			return
		}
		ack := &qyproto.DataAck{Option: &qyproto.DataOption{ConnectID: opt.ConnectID, DstIP: opt.DstIP, DstPort: opt.DstPort}}
		if err := qyproto.WriteDataFrame(conn, qyproto.DataVerPlain, ack.Marshal()); err != nil {
			return
		}
		_, _ = io.Copy(conn, conn)
	}()

	// Mock CPL control server returning dataPort.
	ctrlLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ctrlLn.Close()
	go func() {
		conn, err := ctrlLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		mt, _, err := qyproto.ReadCPLFrame(conn)
		if err != nil || mt != qyproto.CPLMsgConnect {
			return
		}
		ack := &qyproto.ConnectAck{
			Type:      3,
			NodeID:    1,
			ConnectID: "mock-go-engine",
			ConfigInfo: &qyproto.ConfigInfo{
				MTU:          1300,
				TCPDataPorts: []uint32{uint32(dataPort)},
				DataToken:    "tok",
			},
		}
		_ = qyproto.WriteCPLFrame(conn, qyproto.CPLMsgConnectAck, ack.Marshal())
		for {
			t2, _, err := qyproto.ReadCPLFrame(conn)
			if err != nil || t2 == qyproto.CPLMsgDisconnect {
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	cc, ack, err := qyproto.DialControl(ctx, ctrlLn.Addr().String(), &qyproto.Connect{Type: 1, Version: "1"})
	if err != nil {
		t.Fatal(err)
	}
	ls := qyproto.NewLinkSession(net.JoinHostPort("127.0.0.1", strconv.Itoa(ctrlLn.Addr().(*net.TCPAddr).Port)), cc, ack)
	ls.RecordWorkingTCP(uint32(dataPort), false)
	eng := New(Config{ZoneFlag: "sg"})
	eng.pool = qyproto.NewMultiLinkPool(ls)
	defer eng.Close()

	clientEnd, proxyEnd := net.Pipe()
	defer clientEnd.Close()

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- eng.ServeTCPConn(ctx, proxyEnd, net.IPv4(47, 84, 153, 123), 4070)
	}()

	msg := []byte("hello-pure-go-engine")
	if _, err := clientEnd.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(clientEnd, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, msg) {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
	_ = clientEnd.Close()
	<-serveDone
}

func TestEngineDualLegRaceFallsBackToTCP(t *testing.T) {
	dataLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dataLn.Close()
	dataPort := dataLn.Addr().(*net.TCPAddr).Port

	go func() {
		conn, err := dataLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, payload, err := qyproto.ReadDataFrame(conn)
		if err != nil {
			return
		}
		var opt qyproto.DataOption
		if err := opt.Unmarshal(payload); err != nil {
			return
		}
		ack := &qyproto.DataAck{Option: &qyproto.DataOption{ConnectID: opt.ConnectID, DstIP: opt.DstIP, DstPort: opt.DstPort}}
		if err := qyproto.WriteDataFrame(conn, qyproto.DataVerPlain, ack.Marshal()); err != nil {
			return
		}
		_, _ = io.Copy(conn, conn)
	}()

	ctrlLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ctrlLn.Close()
	go func() {
		conn, err := ctrlLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		mt, _, err := qyproto.ReadCPLFrame(conn)
		if err != nil || mt != qyproto.CPLMsgConnect {
			return
		}
		ack := &qyproto.ConnectAck{
			Type:      3,
			NodeID:    1,
			ConnectID: "mock-race-engine",
			ConfigInfo: &qyproto.ConfigInfo{
				MTU:          1300,
				TCPDataPorts: []uint32{uint32(dataPort)},
				UDPDataPorts: []uint32{1}, // unreachable UDP/KCP port
				DataToken:    "tok",
			},
		}
		_ = qyproto.WriteCPLFrame(conn, qyproto.CPLMsgConnectAck, ack.Marshal())
		for {
			t2, _, err := qyproto.ReadCPLFrame(conn)
			if err != nil || t2 == qyproto.CPLMsgDisconnect {
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	cc, ack, err := qyproto.DialControl(ctx, ctrlLn.Addr().String(), &qyproto.Connect{Type: 1, Version: "1"})
	if err != nil {
		t.Fatal(err)
	}
	ls := qyproto.NewLinkSession(net.JoinHostPort("127.0.0.1", strconv.Itoa(ctrlLn.Addr().(*net.TCPAddr).Port)), cc, ack)
	ls.RecordWorkingTCP(uint32(dataPort), false)
	eng := New(Config{ZoneFlag: "sg", UseKCPForTCP: true})
	eng.pool = qyproto.NewMultiLinkPool(ls)
	defer eng.Close()

	clientEnd, proxyEnd := net.Pipe()
	defer clientEnd.Close()

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- eng.ServeTCPConn(ctx, proxyEnd, net.IPv4(47, 84, 153, 123), 4070)
	}()

	msg := []byte("dual-leg-race-ok")
	if _, err := clientEnd.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(clientEnd, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, msg) {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
	_ = clientEnd.Close()
	<-serveDone
}

func TestShouldUseKCPForPort(t *testing.T) {
	for _, port := range []uint32{80, 443} {
		if shouldUseKCPForPort(port) {
			t.Fatalf("shouldUseKCPForPort(%d) = true, want false", port)
		}
	}
	for _, port := range []uint32{4060, 4080, 21308} {
		if !shouldUseKCPForPort(port) {
			t.Fatalf("shouldUseKCPForPort(%d) = false, want true", port)
		}
	}
}

func TestGradedCandidateLessPrefersE2EOverHeartbeat(t *testing.T) {
	hbFast := gradedCandidate{origIdx: 0, ok: true, hasE2E: false, score: 8.5}
	e2eSlow := gradedCandidate{origIdx: 1, ok: true, hasE2E: true, score: 38.0}
	e2eFast := gradedCandidate{origIdx: 2, ok: true, hasE2E: true, score: 35.0}
	failed := gradedCandidate{origIdx: 3, ok: false, hasE2E: false, score: 0}

	if !gradedCandidateLess(e2eSlow, hbFast) {
		t.Fatal("expected E2E grade to outrank faster 1-hop heartbeat grade")
	}
	if gradedCandidateLess(hbFast, e2eSlow) {
		t.Fatal("1-hop heartbeat grade must not outrank E2E grade")
	}
	if !gradedCandidateLess(e2eFast, e2eSlow) {
		t.Fatal("lower-score E2E grade should outrank higher-score E2E grade")
	}
	if !gradedCandidateLess(hbFast, failed) {
		t.Fatal("working heartbeat grade should outrank failed grade")
	}
}
