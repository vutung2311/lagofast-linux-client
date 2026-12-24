package qyproto

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// LinkState represents the live health of a QyProxy control link.
type LinkState int

const (
	LinkHealthy LinkState = iota
	LinkDegraded
	LinkDown
)

func (s LinkState) String() string {
	switch s {
	case LinkHealthy:
		return "healthy"
	case LinkDegraded:
		return "degraded"
	default:
		return "down"
	}
}

// LinkMetrics is a snapshot of a LinkSession's health and latency.
type LinkMetrics struct {
	EntryAddr string
	ConnectID string
	State     LinkState
	RTT       time.Duration
	MissedHB  int
}

// LinkSession owns one authenticated CPL ControlClient and tracks its health
// via periodic heartbeat/ack RTT measurements.
type LinkSession struct {
	entryIP     string
	controlPort int
	entryAddr   string
	client      *ControlClient
	ack         *ConnectAck

	mu         sync.Mutex
	state      LinkState
	rtt        time.Duration
	missedHB   int
	hbInterval time.Duration
	hbMax      int
	hbSentAt       time.Time
	hbWaiting      bool
	hbProbeCh      chan time.Duration
	workingTCPPort uint32
	workingTCPTLS  bool
	hasWorkingTCP  bool
	workingUDPPort uint32
	closed         bool
	logf           func(string, ...any)

	done chan struct{}
	once sync.Once
	wg   sync.WaitGroup
}

// NewLinkSession wraps an authenticated ControlClient and starts background
// heartbeat/health monitoring. Call Close to stop the goroutines and disconnect.
func NewLinkSession(entryAddr string, client *ControlClient, ack *ConnectAck) *LinkSession {
	host, portStr, _ := net.SplitHostPort(entryAddr)
	port, _ := strconv.Atoi(portStr)
	hbIntvl := 10 * time.Second
	hbMax := 5
	if ack != nil && ack.ConfigInfo != nil {
		if ack.ConfigInfo.HeartbeatInterval > 0 {
			hbIntvl = time.Duration(ack.ConfigInfo.HeartbeatInterval) * time.Second
		}
		if ack.ConfigInfo.HeartbeatMaxTimes > 0 {
			hbMax = int(ack.ConfigInfo.HeartbeatMaxTimes)
		}
	}
	ls := &LinkSession{
		entryIP:     host,
		controlPort: port,
		entryAddr:   entryAddr,
		client:      client,
		ack:         ack,
		state:       LinkHealthy,
		hbInterval:  hbIntvl,
		hbMax:       hbMax,
		done:        make(chan struct{}),
	}
	if client != nil {
		ls.wg.Add(2)
		go ls.readLoop()
		go ls.heartbeatLoop()
	}
	return ls
}

// Metrics returns a snapshot of the link's current health metrics.
func (ls *LinkSession) Metrics() LinkMetrics {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	var cid string
	if ls.ack != nil {
		cid = ls.ack.ConnectID
	}
	return LinkMetrics{
		EntryAddr: ls.entryAddr,
		ConnectID: cid,
		State:     ls.state,
		RTT:       ls.rtt,
		MissedHB:  ls.missedHB,
	}
}

// Ack returns the ConnectAck returned when this link authenticated.
func (ls *LinkSession) Ack() *ConnectAck {
	return ls.ack
}

// RecordWorkingTCP remembers the last port and transport (plain XOR7 vs TLS)
// that completed a data-channel handshake on this link.
func (ls *LinkSession) RecordWorkingTCP(port uint32, useTLS bool) {
	ls.mu.Lock()
	ls.workingTCPPort = port
	ls.workingTCPTLS = useTLS
	ls.hasWorkingTCP = true
	ls.mu.Unlock()
}

// WorkingTCP returns the cached TCP data port and TLS preference, if any.
func (ls *LinkSession) WorkingTCP() (port uint32, useTLS bool, ok bool) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	return ls.workingTCPPort, ls.workingTCPTLS, ls.hasWorkingTCP
}

// RecordWorkingUDP remembers the last UDP data port that succeeded on this link.
func (ls *LinkSession) RecordWorkingUDP(port uint32) {
	ls.mu.Lock()
	ls.workingUDPPort = port
	ls.mu.Unlock()
}

// PreferredTCPPorts returns TCPDataPorts ordered with the last working port
// first, then remaining ports != controlPort, then controlPort.
func (ls *LinkSession) PreferredTCPPorts() []uint32 {
	if ls.ack == nil || ls.ack.ConfigInfo == nil {
		return nil
	}
	ls.mu.Lock()
	cached := ls.workingTCPPort
	hasCached := ls.hasWorkingTCP
	ls.mu.Unlock()

	var first, diff, same []uint32
	for _, p := range ls.ack.ConfigInfo.TCPDataPorts {
		if hasCached && p == cached {
			first = append(first, p)
		} else if int(p) != ls.controlPort {
			diff = append(diff, p)
		} else {
			same = append(same, p)
		}
	}
	out := make([]uint32, 0, len(first)+len(diff)+len(same))
	out = append(out, first...)
	out = append(out, diff...)
	out = append(out, same...)
	return out
}

// PreferredUDPPorts returns UDPDataPorts ordered with the last working port first.
func (ls *LinkSession) PreferredUDPPorts() []uint32 {
	if ls.ack == nil || ls.ack.ConfigInfo == nil {
		return nil
	}
	ls.mu.Lock()
	cached := ls.workingUDPPort
	ls.mu.Unlock()

	if cached == 0 {
		return append([]uint32(nil), ls.ack.ConfigInfo.UDPDataPorts...)
	}
	var first, rest []uint32
	for _, p := range ls.ack.ConfigInfo.UDPDataPorts {
		if p == cached {
			first = append(first, p)
		} else {
			rest = append(rest, p)
		}
	}
	return append(first, rest...)
}

// SetLogger configures an optional logger for control-channel read errors.
func (ls *LinkSession) SetLogger(fn func(string, ...any)) {
	ls.mu.Lock()
	ls.logf = fn
	ls.mu.Unlock()
}

func (ls *LinkSession) readLoop() {
	defer ls.wg.Done()
	for {
		msgType, _, err := ls.client.ReadFrame()
		if err != nil {
			ls.mu.Lock()
			closed := ls.closed
			logf := ls.logf
			ls.mu.Unlock()
			if !closed && logf != nil {
				logf("[QyProto] control readLoop %s error: %v\n", ls.entryAddr, err)
			}
			ls.markDown()
			return
		}
		if msgType == CPLMsgHeartbeatAck {
			ls.mu.Lock()
			if ls.hbWaiting {
				rtt := time.Since(ls.hbSentAt)
				ls.rtt = rtt
				ls.hbWaiting = false
				if ls.hbProbeCh != nil {
					select {
					case ls.hbProbeCh <- rtt:
					default:
					}
					ls.hbProbeCh = nil
				}
			}
			ls.missedHB = 0
			if ls.state != LinkDown {
				ls.state = LinkHealthy
			}
			ls.mu.Unlock()
		}
	}
}

func (ls *LinkSession) heartbeatLoop() {
	defer ls.wg.Done()
	// Warm RTT right away instead of waiting a full heartbeat interval.
	initTimer := time.NewTimer(1 * time.Second)
	select {
	case <-ls.done:
		initTimer.Stop()
		return
	case <-initTimer.C:
		ls.SendHeartbeatNow()
	}
	ticker := time.NewTicker(ls.hbInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ls.done:
			return
		case <-ticker.C:
			ls.SendHeartbeatNow()
		}
	}
}

// SendHeartbeatNow sends one heartbeat and updates missed-HB/degraded state.
func (ls *LinkSession) SendHeartbeatNow() {
	ls.mu.Lock()
	if ls.closed || ls.state == LinkDown {
		ls.mu.Unlock()
		return
	}
	if ls.hbWaiting {
		ls.missedHB++
		if ls.missedHB >= ls.hbMax {
			ls.state = LinkDown
			ls.mu.Unlock()
			return
		}
		ls.state = LinkDegraded
	}
	ls.hbSentAt = time.Now()
	ls.hbWaiting = true
	ls.mu.Unlock()

	if err := ls.client.SendHeartbeat(); err != nil {
		ls.markDown()
	}
}

// ProbeHeartbeat sends a single CPL heartbeat frame and waits for the matching
// HeartbeatAck, returning the measured round-trip duration.
func (ls *LinkSession) ProbeHeartbeat(ctx context.Context) (time.Duration, error) {
	ch := make(chan time.Duration, 1)
	ls.mu.Lock()
	if ls.closed || ls.state == LinkDown {
		ls.mu.Unlock()
		return 0, errors.New("qyproto: link session down")
	}
	ls.hbProbeCh = ch
	ls.hbSentAt = time.Now()
	ls.hbWaiting = true
	ls.mu.Unlock()

	if err := ls.client.SendHeartbeat(); err != nil {
		ls.mu.Lock()
		if ls.hbProbeCh == ch {
			ls.hbProbeCh = nil
		}
		ls.mu.Unlock()
		ls.markDown()
		return 0, err
	}

	select {
	case rtt := <-ch:
		return rtt, nil
	case <-ctx.Done():
		ls.mu.Lock()
		if ls.hbProbeCh == ch {
			ls.hbProbeCh = nil
		}
		ls.mu.Unlock()
		return 0, ctx.Err()
	case <-ls.done:
		return 0, errors.New("qyproto: link session closed")
	}
}

func (ls *LinkSession) markDown() {
	ls.mu.Lock()
	ls.state = LinkDown
	ls.mu.Unlock()
}

// Close stops background monitoring and disconnects the control client.
func (ls *LinkSession) Close() error {
	var err error
	ls.once.Do(func() {
		ls.mu.Lock()
		ls.closed = true
		ls.state = LinkDown
		ls.mu.Unlock()
		close(ls.done)
		if ls.client != nil {
			err = ls.client.Disconnect()
		}
		ls.wg.Wait()
	})
	return err
}

// MultiLinkPool manages a primary and backup LinkSessions, selecting the
// healthiest/lowest-RTT link and failing over automatically on dial errors.
type MultiLinkPool struct {
	mu    sync.RWMutex
	links []*LinkSession
}

// NewMultiLinkPool creates a pool from ordered links (primary first).
func NewMultiLinkPool(links ...*LinkSession) *MultiLinkPool {
	copied := make([]*LinkSession, len(links))
	copy(copied, links)
	return &MultiLinkPool{links: copied}
}

// Add appends a link session to the pool.
func (p *MultiLinkPool) Add(ls *LinkSession) {
	p.mu.Lock()
	p.links = append(p.links, ls)
	p.mu.Unlock()
}

// ReplaceLinks atomically swaps the pool's link sessions with links and closes
// the previous sessions.
func (p *MultiLinkPool) ReplaceLinks(links ...*LinkSession) {
	next := append([]*LinkSession(nil), links...)
	p.mu.Lock()
	old := p.links
	p.links = next
	p.mu.Unlock()
	for _, ls := range old {
		if ls != nil {
			_ = ls.Close()
		}
	}
}

// ActiveLink returns the best healthy link (lowest measured RTT, preserving
// original order when RTT has not yet been measured). Falls back to degraded
// links if none are healthy.
func (p *MultiLinkPool) ActiveLink() *LinkSession {
	ordered := p.orderedCandidates()
	if len(ordered) == 0 {
		return nil
	}
	return ordered[0]
}

func (p *MultiLinkPool) orderedCandidates() []*LinkSession {
	p.mu.RLock()
	links := append([]*LinkSession(nil), p.links...)
	p.mu.RUnlock()

	var healthy, degraded []*LinkSession
	for _, ls := range links {
		m := ls.Metrics()
		switch m.State {
		case LinkHealthy:
			healthy = append(healthy, ls)
		case LinkDegraded:
			degraded = append(degraded, ls)
		}
	}
	// Prefer measured lowest RTT among healthy links; keep insertion order if RTT == 0.
	sortLinksByRTT(healthy)
	sortLinksByRTT(degraded)
	return append(healthy, degraded...)
}

func sortLinksByRTT(links []*LinkSession) {
	for i := 1; i < len(links); i++ {
		for j := i; j > 0; j-- {
			a := links[j-1].Metrics().RTT
			b := links[j].Metrics().RTT
			if b > 0 && (a == 0 || b < a) {
				links[j-1], links[j] = links[j], links[j-1]
			} else {
				break
			}
		}
	}
}

// DialDataTCP opens a TCP/TLS data tunnel on the active link, trying preferred
// non-control TCPDataPorts first and automatically failing over across links.
func (p *MultiLinkPool) DialDataTCP(ctx context.Context, opt *DataOption) (net.Conn, *DataAck, *LinkSession, error) {
	if opt == nil {
		return nil, nil, nil, errors.New("qyproto: nil DataOption")
	}
	candidates := p.orderedCandidates()
	if len(candidates) == 0 {
		return nil, nil, nil, errors.New("qyproto: no healthy links in pool")
	}
	var lastErr error
	for _, ls := range candidates {
		ports := ls.PreferredTCPPorts()
		if len(ports) == 0 || ls.ack == nil || ls.ack.ConfigInfo == nil {
			continue
		}
		lopt := *opt
		lopt.ConnectID = ls.ack.ConnectID
		lopt.Token = ls.ack.ConfigInfo.DataToken
		if lopt.MTU == 0 {
			lopt.MTU = ls.ack.ConfigInfo.MTU
		}
		cachedPort, cachedTLS, hasCached := ls.WorkingTCP()
		tryDial := func(useTLS bool, addr string, timeout time.Duration) (net.Conn, *DataAck, error) {
			pctx := ctx
			cancel := func() {}
			if timeout > 0 {
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > timeout {
					pctx, cancel = context.WithTimeout(ctx, timeout)
				}
			}
			defer cancel()
			if useTLS {
				return DialDataTLS(pctx, addr, &lopt)
			}
			return DialDataTCP(pctx, addr, &lopt)
		}
		for _, port := range ports {
			addr := net.JoinHostPort(ls.entryIP, strconv.Itoa(int(port)))
			// Prefer TLS first on uncached ports to match live LagoFast relays
			// and avoid a wasted plain-TCP EOF round-trip on first connect.
			firstTLS := !(hasCached && port == cachedPort && !cachedTLS)
			conn, ack, err := tryDial(firstTLS, addr, 1500*time.Millisecond)
			if err != nil {
				lastErr = err
				conn, ack, err = tryDial(!firstTLS, addr, 0)
				if err != nil {
					lastErr = err
					continue
				}
				ls.RecordWorkingTCP(port, !firstTLS)
				return conn, ack, ls, nil
			}
			ls.RecordWorkingTCP(port, firstTLS)
			return conn, ack, ls, nil
		}
	}
	return nil, nil, nil, fmt.Errorf("qyproto: all links failed DialDataTCP: %w", lastErr)
}

// DialDataUDP opens a UDP data tunnel on the active link, failing over to backups.
func (p *MultiLinkPool) DialDataUDP(ctx context.Context, opt *DataOption) (*UDPSession, *DataAck, *LinkSession, error) {
	if opt == nil {
		return nil, nil, nil, errors.New("qyproto: nil DataOption")
	}
	candidates := p.orderedCandidates()
	if len(candidates) == 0 {
		return nil, nil, nil, errors.New("qyproto: no healthy links in pool")
	}
	var lastErr error
	for _, ls := range candidates {
		if ls.ack == nil || ls.ack.ConfigInfo == nil {
			continue
		}
		lopt := *opt
		lopt.ConnectID = ls.ack.ConnectID
		lopt.Token = ls.ack.ConfigInfo.DataToken
		if lopt.MTU == 0 {
			lopt.MTU = ls.ack.ConfigInfo.MTU
		}
		for _, port := range ls.PreferredUDPPorts() {
			addr := net.JoinHostPort(ls.entryIP, strconv.Itoa(int(port)))
			sess, ack, err := DialDataUDP(ctx, addr, &lopt)
			if err == nil {
				ls.RecordWorkingUDP(port)
				return sess, ack, ls, nil
			}
			lastErr = err
		}
	}
	return nil, nil, nil, fmt.Errorf("qyproto: all links failed DialDataUDP: %w", lastErr)
}

// DialDataKCP opens a KCP-over-UDP data tunnel on the active link, failing over to backups.
func (p *MultiLinkPool) DialDataKCP(ctx context.Context, opt *DataOption) (*KCPConn, *DataAck, *LinkSession, error) {
	if opt == nil {
		return nil, nil, nil, errors.New("qyproto: nil DataOption")
	}
	candidates := p.orderedCandidates()
	if len(candidates) == 0 {
		return nil, nil, nil, errors.New("qyproto: no healthy links in pool")
	}
	var lastErr error
	for _, ls := range candidates {
		if ls.ack == nil || ls.ack.ConfigInfo == nil {
			continue
		}
		lopt := *opt
		lopt.ConnectID = ls.ack.ConnectID
		lopt.Token = ls.ack.ConfigInfo.DataToken
		if lopt.MTU == 0 {
			lopt.MTU = ls.ack.ConfigInfo.MTU
		}
		for _, port := range ls.PreferredUDPPorts() {
			addr := net.JoinHostPort(ls.entryIP, strconv.Itoa(int(port)))
			conn, ack, err := DialDataKCP(ctx, addr, &lopt)
			if err == nil {
				ls.RecordWorkingUDP(port)
				return conn, ack, ls, nil
			}
			lastErr = err
		}
	}
	return nil, nil, nil, fmt.Errorf("qyproto: all links failed DialDataKCP: %w", lastErr)
}

// Close disconnects every link in the pool.
func (p *MultiLinkPool) Close() {
	p.mu.RLock()
	links := append([]*LinkSession(nil), p.links...)
	p.mu.RUnlock()
	for _, ls := range links {
		_ = ls.Close()
	}
}
