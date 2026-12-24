package goengine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lagofast/lagofast-vpn/pkg/qyproto"
)

// LinkTarget identifies one relay entry address and its ordered hop chain.
type LinkTarget struct {
	EntryAddr string
	Hops      []qyproto.NodeInfo
}

// Config configures the pure-Go transparent-proxy engine.
type Config struct {
	Links        []LinkTarget
	Username     string
	Password     string
	AreaID       uint32
	GameID       string
	ZoneFlag     string
	DevSN        string
	BypassMark   int
	UseKCPForTCP bool
	ProbeAddr    string
	ProbeAddrs   []string
	CgroupPath   string
	CIDRs        []string
	ExcludeIPs   []string
	Runner       *Redirector
	OnStatus     func(state string, rttMs float64, activeLink string)
	Logf         func(format string, args ...any)
}

type udpClientKey [6]byte

func makeUDPClientKey(addr *net.UDPAddr) (udpClientKey, bool) {
	var key udpClientKey
	if addr == nil {
		return key, false
	}
	ip4 := addr.IP.To4()
	if ip4 == nil {
		return key, false
	}
	copy(key[0:4], ip4)
	key[4] = byte(addr.Port >> 8)
	key[5] = byte(addr.Port)
	return key, true
}

type udpClientEntry struct {
	sess     *qyproto.UDPSession
	lastUsed atomic.Int64 // unix nanos
}

// Stats reports live active session counts inside the pure-Go engine.
type Stats struct {
	ActiveTCP int
	ActiveUDP int
}

// Engine runs a pure-Go QyProxy transparent proxy using Linux nftables
// redirect (TCP) and TPROXY (UDP) backed by qyproto.MultiLinkPool.
type Engine struct {
	cfg        Config
	pool       *qyproto.MultiLinkPool
	tcpLn      *net.TCPListener
	udpConn    *net.UDPConn
	udpReplies *UDPReplyPool
	redirector *Redirector

	mu            sync.RWMutex
	udpMap        map[udpClientKey]*udpClientEntry
	activeLinkIdx int
	started       bool
	closed        bool
	activeTCP     atomic.Int32
	activeUDP     atomic.Int32

	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
	wg     sync.WaitGroup
}

// New creates an Engine ready to be started via Start.
func New(cfg Config) *Engine {
	if cfg.DevSN == "" {
		cfg.DevSN = "c7a544b6-7917-488b-b892-06b297b1028b"
	}
	if cfg.ZoneFlag == "" {
		cfg.ZoneFlag = "sg"
	}
	return &Engine{
		cfg:        cfg,
		udpReplies: NewUDPReplyPool(),
		udpMap:     make(map[udpClientKey]*udpClientEntry),
	}
}

// Stats returns live counts of active TCP and UDP relay sessions.
func (e *Engine) Stats() Stats {
	if e == nil {
		return Stats{}
	}
	return Stats{
		ActiveTCP: int(e.activeTCP.Load()),
		ActiveUDP: int(e.activeUDP.Load()),
	}
}

func (e *Engine) recoverPanic(where string) {
	if r := recover(); r != nil {
		e.logf("[GoEngine] recovered panic in %s: %v\n", where, r)
	}
}

func (e *Engine) logf(format string, args ...any) {
	if e.cfg.Logf != nil {
		e.cfg.Logf(format, args...)
	}
}

func (e *Engine) buildConnectReq(hops []qyproto.NodeInfo, linkIdx int) *qyproto.Connect {
	devSN := e.cfg.DevSN
	if linkIdx > 0 {
		devSN = fmt.Sprintf("%s-l%d", devSN, linkIdx)
	}
	return &qyproto.Connect{
		Type:     1,
		Version:  "1",
		AuthType: 0,
		UserInfo: &qyproto.UserInfo{
			Username:        e.cfg.Username,
			Password:        e.cfg.Password,
			DevType:         "20",
			DevSN:           devSN,
			ProductLine:     "lagofast-android",
			ClientVersion:   "2.2.0.0",
			ShuntIdentifier: e.cfg.ZoneFlag,
			AreaID:          e.cfg.AreaID,
			GameID:          e.cfg.GameID,
			GameIdentifier:  e.cfg.ZoneFlag,
			TunnelName:      "lagofast0",
			ClientMode:      "1",
		},
		ClientInfo: &qyproto.ClientInfo{
			Type:   0,
			NodeID: 0,
		},
		ConnectInfo: &qyproto.ConnectInfo{
			CleanStart:               false,
			ConnectExpiryInterval:    1800,
			ServiceAbility:           4,
			TCPMaxConnections:        256,
			UDPMaxConnections:        512,
			ICMPMaxConnections:       64,
			ConnectionIdleTimeoutTCP: 60,
			ConnectionIdleTimeoutUDP: 60,
		},
		NodeList: &qyproto.NodeList{HopInfo: hops},
	}
}

func (e *Engine) dialLink(idx int) (*qyproto.LinkSession, error) {
	t := e.cfg.Links[idx]
	dctx, cancel := context.WithTimeout(e.ctx, 8*time.Second)
	defer cancel()
	cc, ack, err := qyproto.DialControlTLS(dctx, t.EntryAddr, e.buildConnectReq(t.Hops, idx))
	if err != nil {
		return nil, err
	}
	ls := qyproto.NewLinkSession(t.EntryAddr, cc, ack)
	ls.SetLogger(e.logf)
	return ls, nil
}

func (e *Engine) failoverReconnect() *qyproto.LinkSession {
	n := len(e.cfg.Links)
	if n == 0 || e.ctx.Err() != nil {
		return nil
	}
	e.mu.RLock()
	start := e.activeLinkIdx
	closed := e.closed
	e.mu.RUnlock()
	if closed {
		return nil
	}
	for offset := 1; offset <= n; offset++ {
		if e.ctx.Err() != nil {
			return nil
		}
		idx := (start + offset) % n
		ls, err := e.dialLink(idx)
		if err != nil {
			e.logf("[GoEngine] Failover dial %s failed: %v\n", e.cfg.Links[idx].EntryAddr, err)
			continue
		}
		e.mu.Lock()
		if e.closed {
			e.mu.Unlock()
			_ = ls.Close()
			return nil
		}
		e.activeLinkIdx = idx
		e.mu.Unlock()
		e.pool.ReplaceLinks(ls)
		m := ls.Metrics()
		e.logf("[GoEngine] Failover/reconnected to %s (connect_id=%s)\n", m.EntryAddr, m.ConnectID)
		return ls
	}
	return nil
}

type gradedCandidate struct {
	origIdx int
	target  LinkTarget
	grade   RouteGrade
	score   float64
	hasE2E  bool
	ok      bool
}

func gradedCandidateLess(a, b gradedCandidate) bool {
	if a.ok != b.ok {
		return a.ok
	}
	if a.ok && a.hasE2E != b.hasE2E {
		return a.hasE2E
	}
	if a.ok && a.score != b.score {
		return a.score < b.score
	}
	return a.origIdx < b.origIdx
}

func (e *Engine) selectBestLink(ctx context.Context) (*qyproto.LinkSession, error) {
	if len(e.cfg.Links) <= 1 {
		var firstErr error
		for i := range e.cfg.Links {
			ls, err := e.dialLink(i)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				e.logf("[GoEngine] Control dial %s failed: %v\n", e.cfg.Links[i].EntryAddr, err)
				continue
			}
			e.mu.Lock()
			e.activeLinkIdx = i
			e.mu.Unlock()
			return ls, nil
		}
		return nil, firstErr
	}

	probeTargets := append([]string(nil), e.cfg.ProbeAddrs...)
	if len(probeTargets) == 0 && e.cfg.ProbeAddr != "" {
		probeTargets = []string{e.cfg.ProbeAddr}
	}
	preferredTargetIdx := 0

	gradeLimit := len(e.cfg.Links)
	if gradeLimit > 4 {
		gradeLimit = 4
	}

	results := make([]gradedCandidate, 0, gradeLimit)
	var (
		lastLS   *qyproto.LinkSession
		lastIdx  = -1
		firstErr error
	)

	for i := 0; i < gradeLimit; i++ {
		if ctx.Err() != nil {
			break
		}
		if lastLS != nil {
			if cerr := lastLS.Close(); cerr != nil {
				e.logf("[GoEngine] Close candidate %s error: %v\n", e.cfg.Links[lastIdx].EntryAddr, cerr)
			}
			lastLS = nil
			lastIdx = -1
		}
		t := e.cfg.Links[i]
		ls, err := e.dialLink(i)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			e.logf("[GoEngine] Route grade %s (%d hops): control dial failed (%v)\n", t.EntryAddr, len(t.Hops), err)
			results = append(results, gradedCandidate{origIdx: i, target: t})
			continue
		}
		lastLS = ls
		lastIdx = i

		var (
			primaryGrade RouteGrade
			primaryKind  string
			usedHost     string
			usedTarget   string
			primaryOK    bool
			lastE2EErr   error
		)
		// Try the preferred target first so links compare apples-to-apples,
		// falling back to backup targets if a single target hiccups.
		for offset := 0; offset < len(probeTargets); offset++ {
			tIdx := (preferredTargetIdx + offset) % len(probeTargets)
			host, port, ok := parseProbeAddr(probeTargets[tIdx])
			if !ok {
				continue
			}
			g, kind, gerr := gradeLinkE2E(ctx, ls, e.cfg.ZoneFlag, host, port, 8, e.cfg.UseKCPForTCP)
			if gerr != nil {
				lastE2EErr = gerr
				continue
			}
			primaryGrade = g
			primaryKind = kind
			usedHost = host
			usedTarget = probeTargets[tIdx]
			primaryOK = true
			if i == 0 {
				preferredTargetIdx = tIdx
			}
			break
		}

		if !primaryOK {
			hbGrade, hberr := gradeLinkHeartbeat(ctx, ls, 5)
			if hberr != nil {
				e.logf("[GoEngine] Route grade %s (%d hops): e2e=%v hb=%v\n", t.EntryAddr, len(t.Hops), lastE2EErr, hberr)
				results = append(results, gradedCandidate{origIdx: i, target: t})
				continue
			}
			primaryGrade = hbGrade
			primaryKind = "hb"
			usedTarget = "hb"
		}

		udpDstIP := usedHost
		if udpDstIP == "" {
			if h, _, err := net.SplitHostPort(t.EntryAddr); err == nil {
				udpDstIP = h
			}
		}
		udpGrade, udpErr := gradeLinkUDP(ctx, ls, e.cfg.ZoneFlag, udpDstIP, 5)
		udpOK := udpErr == nil
		finalScore := CombineRouteGrades(primaryGrade, udpGrade, udpOK)
		hasE2E := primaryKind == "e2e-kcp" || primaryKind == "e2e-tcp"

		udpDesc := "fail(+50)"
		if udpOK {
			udpDesc = fmt.Sprintf("p50=%.1fms/jit=%.1fms/loss=%.0f%%", udpGrade.P50Ms, udpGrade.JitterMs, udpGrade.LossRate*100)
		}
		e.logf("[GoEngine] Route grade %s (%d hops) target=%s: %s=%.1fms p95=%.1fms jit=%.1fms loss=%.0f%% udp=%s score=%.1f\n",
			t.EntryAddr, len(t.Hops), usedTarget, primaryKind, primaryGrade.P50Ms, primaryGrade.P95Ms, primaryGrade.JitterMs, primaryGrade.LossRate*100, udpDesc, finalScore)
		results = append(results, gradedCandidate{origIdx: i, target: t, grade: primaryGrade, score: finalScore, hasE2E: hasE2E, ok: true})
	}

	sort.SliceStable(results, func(i, j int) bool {
		return gradedCandidateLess(results[i], results[j])
	})

	reordered := make([]LinkTarget, 0, len(e.cfg.Links))
	winnerOrigIdx := -1
	var winnerGrade RouteGrade
	var winnerScore float64
	winnerGraded := false
	for _, r := range results {
		if len(reordered) == 0 {
			winnerOrigIdx = r.origIdx
			winnerGrade = r.grade
			winnerScore = r.score
			winnerGraded = r.ok
		}
		reordered = append(reordered, r.target)
	}
	for i := gradeLimit; i < len(e.cfg.Links); i++ {
		reordered = append(reordered, e.cfg.Links[i])
	}
	e.cfg.Links = reordered

	if winnerGraded {
		e.logf("[GoEngine] Selected best graded route: %s (score=%.1f, p50=%.1fms, p95=%.1fms, jit=%.1fms)\n",
			e.cfg.Links[0].EntryAddr, winnerScore, winnerGrade.P50Ms, winnerGrade.P95Ms, winnerGrade.JitterMs)
	}

	// Keep the last-dialed session open if it won; otherwise close it and dial index 0.
	if lastLS != nil && lastIdx == winnerOrigIdx {
		e.mu.Lock()
		e.activeLinkIdx = 0
		e.mu.Unlock()
		return lastLS, nil
	}
	if lastLS != nil {
		if cerr := lastLS.Close(); cerr != nil {
			e.logf("[GoEngine] Close candidate %s error: %v\n", e.cfg.Links[lastIdx].EntryAddr, cerr)
		}
	}

	for i := range e.cfg.Links {
		ls, err := e.dialLink(i)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			e.logf("[GoEngine] Control dial %s failed: %v\n", e.cfg.Links[i].EntryAddr, err)
			continue
		}
		e.mu.Lock()
		e.activeLinkIdx = i
		e.mu.Unlock()
		return ls, nil
	}
	return nil, firstErr
}

// Start authenticates the primary link (lazily reserving backups for failover
// so LagoFast's 1-session-per-account limit never kicks a link with EOF),
// opens TCP redirect + UDP TPROXY listeners, installs nftables rules, and
// starts background forwarding loops.
func (e *Engine) Start(ctx context.Context) error {
	if len(e.cfg.Links) == 0 {
		return errors.New("goengine: no relay links configured")
	}
	e.ctx, e.cancel = context.WithCancel(ctx)
	qyproto.SetBypassMark(e.cfg.BypassMark)

	activeLS, firstErr := e.selectBestLink(e.ctx)
	if activeLS == nil {
		qyproto.SetBypassMark(0)
		return fmt.Errorf("goengine: all relay control links failed: %w", firstErr)
	}
	e.pool = qyproto.NewMultiLinkPool(activeLS)

	tcpLn, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = e.Close()
		return fmt.Errorf("goengine: listen TCP redirect: %w", err)
	}
	e.tcpLn = tcpLn

	udpConn, err := ListenUDPTransparent("127.0.0.1:0")
	if err != nil {
		_ = e.Close()
		return err
	}
	e.udpConn = udpConn

	tcpPort := tcpLn.Addr().(*net.TCPAddr).Port
	udpPort := udpConn.LocalAddr().(*net.UDPAddr).Port

	e.redirector = e.cfg.Runner
	if e.redirector == nil {
		e.redirector = &Redirector{}
	}
	e.redirector.Config = RedirectConfig{
		TCPPort:    tcpPort,
		UDPPort:    udpPort,
		BypassMark: e.cfg.BypassMark,
		CgroupPath: e.cfg.CgroupPath,
		CIDRs:      e.cfg.CIDRs,
		ExcludeIPs: e.cfg.ExcludeIPs,
	}
	if err := e.redirector.Apply(e.ctx); err != nil {
		_ = e.Close()
		return err
	}

	e.mu.Lock()
	e.started = true
	e.mu.Unlock()

	if active := e.pool.ActiveLink(); active != nil {
		m := active.Metrics()
		e.logf("[GoEngine] Active link %s (connect_id=%s, tcp=:%d, udp=:%d)\n",
			m.EntryAddr, m.ConnectID, tcpPort, udpPort)
		if e.cfg.OnStatus != nil {
			e.cfg.OnStatus("CONNECTED", float64(m.RTT.Microseconds())/1000.0, m.EntryAddr)
		}
	}

	e.wg.Add(3)
	go e.acceptTCPLoop()
	go e.udpLoop()
	go e.statusLoop()
	return nil
}

func (e *Engine) acceptTCPLoop() {
	defer e.wg.Done()
	defer e.recoverPanic("acceptTCPLoop")
	for {
		conn, err := e.tcpLn.AcceptTCP()
		if err != nil {
			select {
			case <-e.ctx.Done():
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
		}
		_ = conn.SetNoDelay(true)
		SetTCPQuickAck(conn)

		dstIP, dstPort, oerr := OriginalDstTCP(conn)
		if oerr != nil {
			e.logf("[GoEngine] SO_ORIGINAL_DST failed: %v\n", oerr)
			_ = conn.Close()
			continue
		}
		e.wg.Add(1)
		go func(c *net.TCPConn, ip net.IP, port uint16) {
			defer e.wg.Done()
			_ = e.ServeTCPConn(e.ctx, c, ip, port)
		}(conn, dstIP, dstPort)
	}
}

// shouldUseKCPForPort keeps short-lived HTTP/HTTPS traffic on plain TCP to
// avoid unnecessary KCP tunnel churn while keeping game/combat ports on KCP.
func shouldUseKCPForPort(port uint32) bool {
	return port != 80 && port != 443
}

// dialRelayTCP dials a TCP relay flow. When UseKCPForTCP is true (and the
// destination port is not HTTP/HTTPS), it races KCP-over-UDP and plain TCP/TLS
// concurrently; whichever finishes its DataAck handshake first wins and the
// loser is cancelled and closed cleanly.
func (e *Engine) dialRelayTCP(ctx context.Context, opt *qyproto.DataOption) (net.Conn, error) {
	if !e.cfg.UseKCPForTCP || !shouldUseKCPForPort(opt.DstPort) {
		conn, _, _, err := e.pool.DialDataTCP(ctx, opt)
		if err == nil && e.cfg.UseKCPForTCP {
			e.logf("[GoEngine] TCP %s:%d via tcp", opt.DstIP, opt.DstPort)
		}
		return conn, err
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type raceResult struct {
		conn  net.Conn
		proto string
		err   error
	}
	resCh := make(chan raceResult, 2)

	go func() {
		conn, _, _, err := e.pool.DialDataTCP(raceCtx, opt)
		if err != nil || conn == nil {
			resCh <- raceResult{proto: "tcp", err: err}
			return
		}
		resCh <- raceResult{conn: conn, proto: "tcp"}
	}()
	go func() {
		conn, _, _, err := e.pool.DialDataKCP(raceCtx, opt)
		if err != nil || conn == nil {
			resCh <- raceResult{proto: "kcp", err: err}
			return
		}
		resCh <- raceResult{conn: conn, proto: "kcp"}
	}()

	var lastErr error
	for i := 0; i < 2; i++ {
		r := <-resCh
		if r.err == nil && r.conn != nil {
			cancel()
			e.logf("[GoEngine] TCP %s:%d via %s", opt.DstIP, opt.DstPort, r.proto)
			// Drain and close the losing leg asynchronously so it never leaks an fd.
			if i == 0 {
				go func() {
					defer e.recoverPanic("dialRelayTCP.closer")
					other := <-resCh
					if other.conn != nil {
						_ = other.conn.Close()
					}
				}()
			}
			return r.conn, nil
		}
		lastErr = r.err
	}
	return nil, lastErr
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// unwrapTCPConn returns the underlying *net.TCPConn through wrappers like *tls.Conn.
func unwrapTCPConn(c net.Conn) *net.TCPConn {
	for c != nil {
		if tc, ok := c.(*net.TCPConn); ok {
			return tc
		}
		if u, ok := c.(interface{ NetConn() net.Conn }); ok {
			c = u.NetConn()
			continue
		}
		return nil
	}
	return nil
}

// copyWithQuickAck streams src -> dst while re-arming TCP_QUICKACK after every
// read on Linux TCP sockets (including TLS-wrapped sockets) to prevent 40 ms delayed ACKs.
func copyWithQuickAck(dst, src net.Conn) error {
	tc := unwrapTCPConn(src)
	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	buf := *bp
	for {
		nr, rerr := src.Read(buf)
		if tc != nil {
			SetTCPQuickAck(tc)
		}
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			if werr != nil {
				return werr
			}
			if nw != nr {
				return io.ErrShortWrite
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
	}
}

// ServeTCPConn tunnels an accepted TCP connection to origDstIP:origDstPort
// through the engine's MultiLinkPool (racing KCP and TCP when UseKCPForTCP is true).
func (e *Engine) ServeTCPConn(ctx context.Context, clientConn net.Conn, origDstIP net.IP, origDstPort uint16) error {
	defer e.recoverPanic("ServeTCPConn")
	e.activeTCP.Add(1)
	defer e.activeTCP.Add(-1)
	defer clientConn.Close()
	if e.pool == nil {
		return errors.New("goengine: pool not initialized")
	}

	srcHost, srcPortStr, _ := net.SplitHostPort(clientConn.RemoteAddr().String())
	srcPort, _ := strconv.Atoi(srcPortStr)

	opt := &qyproto.DataOption{
		SrcIP:   srcHost,
		SrcPort: uint32(srcPort),
		DstIP:   origDstIP.String(),
		DstPort: uint32(origDstPort),
		Area:    e.cfg.ZoneFlag,
	}

	dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	relayConn, err := e.dialRelayTCP(dctx, opt)
	if err != nil {
		e.logf("[GoEngine] TCP %s:%d dial failed: %v\n", origDstIP, origDstPort, err)
		return err
	}
	defer relayConn.Close()

	if tc := unwrapTCPConn(relayConn); tc != nil {
		_ = tc.SetNoDelay(true)
		SetTCPQuickAck(tc)
	}

	errCh := make(chan error, 2)
	go func() {
		errCh <- copyWithQuickAck(relayConn, clientConn)
	}()
	go func() {
		errCh <- copyWithQuickAck(clientConn, relayConn)
	}()
	return <-errCh
}

func (e *Engine) udpLoop() {
	defer e.wg.Done()
	defer e.recoverPanic("udpLoop")
	buf := make([]byte, qyproto.UDPHeaderSize+2048)
	oob := make([]byte, 256)
	for {
		n, oobn, _, raddr, err := e.udpConn.ReadMsgUDP(buf[qyproto.UDPHeaderSize:], oob)
		if err != nil {
			select {
			case <-e.ctx.Done():
				return
			default:
				continue
			}
		}
		dstIP4, dstPort, oerr := ParseOrigDstCmsg4(oob[:oobn])
		if oerr != nil {
			continue
		}
		sess, err := e.getOrCreateUDPSession(raddr)
		if err != nil {
			continue
		}
		_ = sess.SendInPlace(dstIP4, dstPort, buf, n)
	}
}

func (e *Engine) getOrCreateUDPSession(clientAddr *net.UDPAddr) (*qyproto.UDPSession, error) {
	key, ok := makeUDPClientKey(clientAddr)
	if !ok {
		return nil, qyproto.ErrNotIPv4
	}
	nowNano := time.Now().UnixNano()
	e.mu.RLock()
	if e.closed {
		e.mu.RUnlock()
		return nil, net.ErrClosed
	}
	if entry, found := e.udpMap[key]; found {
		entry.lastUsed.Store(nowNano)
		e.mu.RUnlock()
		return entry.sess, nil
	}
	e.mu.RUnlock()

	dctx, cancel := context.WithTimeout(e.ctx, 5*time.Second)
	defer cancel()
	sess, _, _, err := e.pool.DialDataUDP(dctx, &qyproto.DataOption{
		SrcIP:   clientAddr.IP.String(),
		SrcPort: uint32(clientAddr.Port),
		Area:    e.cfg.ZoneFlag,
	})
	if err != nil {
		return nil, err
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		_ = sess.Close()
		return nil, net.ErrClosed
	}
	if existing, found := e.udpMap[key]; found {
		existing.lastUsed.Store(nowNano)
		e.mu.Unlock()
		_ = sess.Close()
		return existing.sess, nil
	}
	entry := &udpClientEntry{sess: sess}
	entry.lastUsed.Store(nowNano)
	e.udpMap[key] = entry
	e.activeUDP.Add(1)
	e.mu.Unlock()

	e.wg.Add(1)
	go e.udpReplyLoop(key, clientAddr, sess)
	return sess, nil
}

func (e *Engine) udpReplyLoop(key udpClientKey, clientAddr *net.UDPAddr, sess *qyproto.UDPSession) {
	defer e.wg.Done()
	defer e.recoverPanic("udpReplyLoop")
	defer func() {
		e.mu.Lock()
		if cur, ok := e.udpMap[key]; ok && cur.sess == sess {
			delete(e.udpMap, key)
		}
		e.mu.Unlock()
		e.activeUDP.Add(-1)
		_ = sess.Close()
	}()
	const udpSessionIdleTTL = 30 * time.Second
	buf := make([]byte, 2048)
	for {
		_ = sess.SetReadDeadline(time.Now().Add(udpSessionIdleTTL))
		srcIP, srcPort, payload, err := sess.Recv(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				e.mu.RLock()
				entry := e.udpMap[key]
				idle := entry == nil || time.Now().UnixNano()-entry.lastUsed.Load() >= int64(udpSessionIdleTTL)
				e.mu.RUnlock()
				if idle {
					return
				}
				continue
			}
			return
		}
		if e.udpReplies != nil {
			_ = e.udpReplies.SendFrom(srcIP, srcPort, clientAddr, payload, e.cfg.BypassMark)
		} else {
			_ = SendUDPFrom(srcIP, srcPort, clientAddr, payload, e.cfg.BypassMark)
		}
	}
}

func (e *Engine) statusLoop() {
	defer e.wg.Done()
	defer e.recoverPanic("statusLoop")
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			if e.pool == nil {
				continue
			}
			active := e.pool.ActiveLink()
			if active == nil {
				if e.cfg.OnStatus != nil {
					e.cfg.OnStatus("RECONNECTING", 0, "")
				}
				active = e.failoverReconnect()
				if active == nil {
					if e.cfg.OnStatus != nil {
						e.cfg.OnStatus("DISCONNECTED", 0, "")
					}
					continue
				}
			}
			m := active.Metrics()
			if e.cfg.OnStatus == nil {
				continue
			}
			state := strings.ToUpper(m.State.String())
			if m.State == qyproto.LinkHealthy {
				state = "CONNECTED"
			}
			e.cfg.OnStatus(state, float64(m.RTT.Microseconds())/1000.0, m.EntryAddr)
		}
	}
}

// Close tears down nftables rules, listeners, UDP sessions, and the MultiLinkPool.
func (e *Engine) Close() error {
	e.once.Do(func() {
		e.mu.Lock()
		e.closed = true
		e.mu.Unlock()

		if e.cancel != nil {
			e.cancel()
		}
		if e.redirector != nil {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = e.redirector.Cleanup(cleanupCtx)
			cancel()
		}
		if e.tcpLn != nil {
			_ = e.tcpLn.Close()
		}
		if e.udpConn != nil {
			_ = e.udpConn.Close()
		}
		e.mu.Lock()
		for k, entry := range e.udpMap {
			_ = entry.sess.Close()
			delete(e.udpMap, k)
		}
		e.mu.Unlock()
		e.wg.Wait()
		if e.udpReplies != nil {
			e.udpReplies.Close()
		}
		if e.pool != nil {
			e.pool.Close()
		}
		qyproto.SetBypassMark(0)
	})
	return nil
}
