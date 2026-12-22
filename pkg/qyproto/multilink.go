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
	hbSentAt   time.Time
	hbWaiting  bool
	closed     bool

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

// PreferredTCPPorts returns TCPDataPorts ordered with ports != controlPort first.
func (ls *LinkSession) PreferredTCPPorts() []uint32 {
	if ls.ack == nil || ls.ack.ConfigInfo == nil {
		return nil
	}
	var diff, same []uint32
	for _, p := range ls.ack.ConfigInfo.TCPDataPorts {
		if int(p) != ls.controlPort {
			diff = append(diff, p)
		} else {
			same = append(same, p)
		}
	}
	return append(diff, same...)
}

func (ls *LinkSession) readLoop() {
	defer ls.wg.Done()
	for {
		msgType, _, err := ls.client.ReadFrame()
		if err != nil {
			ls.markDown()
			return
		}
		if msgType == CPLMsgHeartbeatAck {
			ls.mu.Lock()
			if ls.hbWaiting {
				ls.rtt = time.Since(ls.hbSentAt)
				ls.hbWaiting = false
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
		for _, port := range ports {
			addr := net.JoinHostPort(ls.entryIP, strconv.Itoa(int(port)))
			conn, ack, err := DialDataTCP(ctx, addr, &lopt)
			if err == nil {
				return conn, ack, ls, nil
			}
			lastErr = err
			conn, ack, err = DialDataTLS(ctx, addr, &lopt)
			if err == nil {
				return conn, ack, ls, nil
			}
			lastErr = err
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
		for _, port := range ls.ack.ConfigInfo.UDPDataPorts {
			addr := net.JoinHostPort(ls.entryIP, strconv.Itoa(int(port)))
			sess, ack, err := DialDataUDP(ctx, addr, &lopt)
			if err == nil {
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
		for _, port := range ls.ack.ConfigInfo.UDPDataPorts {
			addr := net.JoinHostPort(ls.entryIP, strconv.Itoa(int(port)))
			conn, ack, err := DialDataKCP(ctx, addr, &lopt)
			if err == nil {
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
