package booster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lagofast/lagofast-vpn/pkg/api"
	"github.com/lagofast/lagofast-vpn/pkg/goengine"
	"github.com/lagofast/lagofast-vpn/pkg/model"
	"github.com/lagofast/lagofast-vpn/pkg/procscope"
	"github.com/lagofast/lagofast-vpn/pkg/qyproto"
	"github.com/lagofast/lagofast-vpn/pkg/tunnel"
)

const (
	defaultFallbackNodeIP   = "43.153.212.197"
	defaultFallbackNodePort = 9993
	defaultFallbackPwd      = "tposwy"
	defaultFallbackZoneFlag = "sg"
	defaultTunIPStr         = "10.10.10.2"
	defaultMultiHopTimeout  = 15 * time.Second
)

// ErrAuthFailed is emitted on ActiveTunnel.Done when QyProxy reports an
// authentication failure or forced-offline event.
var ErrAuthFailed = errors.New("engine authentication failed")

// Options configures a LagoFast tunnel runtime instance.
type Options struct {
	Client           *api.Client
	Session          *model.UserSession
	GameID           int
	ZoneID           int
	NodeIP           string
	TunName          string
	MTU              int
	MultiHopMaxLinks int // < 0 defaults to 2; 0 disables multi-hop
	KCP              bool
	KCPMode          tunnel.KCPMode
	KCPTunnels       int
	TCPMultipath     tunnel.TCPMultipathMode
	Capture          CaptureMode
	EngineMode       string // "native" (default) or "go"
	GameNames        []string
	GamePaths        []string
	OnEngineStarting func()
	Logf             func(format string, args ...any)
}

// TunnelInfo describes the live endpoints, interfaces, and capture scope of an ActiveTunnel.
type TunnelInfo struct {
	GameID          int
	ZoneID          int
	NodeIP          string
	NodePort        int
	NodeName        string
	NodeRTT         time.Duration
	MultiHopLinks   int
	MultiHopSummary string
	KCPMode         tunnel.KCPMode
	KCPTunnels      int
	TCPMultipath    tunnel.TCPMultipathMode
	TCPSessions     int
	UDPSessions     int
	TunName         string
	TunIP           net.IP
	PrefixLen       int
	MTU             int
	GatewayIP       net.IP
	GatewayIface    string
	RouteCount      int
	ActiveCIDRs     []string
	CaptureMode     CaptureMode
	EngineMode      string
	CaptureNames    []string
	CapturePaths    []string
	CaptureGroup    string
}

// TunnelConfigParams holds inputs for constructing the QyProxy engine JSON config.
type TunnelConfigParams struct {
	NodeIP      string
	NodePort    int
	GroupID     int
	Token       string
	AccountName string
	PlainPwd    string
	ZoneID      int
	ZoneFlag    string
	TunName     string
	GameID      int
	AcctCustom  map[string]interface{}
	KCP         bool
	KCPMode      tunnel.KCPMode
	KCPTunnels   int
	TCPMultipath tunnel.TCPMultipathMode
	MultiLinks   []map[string]interface{}
}

func resolveKCPConfig(mode tunnel.KCPMode, enabled bool, tunnels int, tcpMultipath tunnel.TCPMultipathMode) tunnel.KCPConfig {
	resolved := mode
	if strings.TrimSpace(string(resolved)) == "" {
		if enabled {
			resolved = tunnel.KCPModeAuto
		} else {
			resolved = tunnel.KCPModeOff
		}
	}
	return tunnel.KCPConfig{
		Mode:         resolved,
		TunnelCount:  tunnels,
		TCPMultipath: tcpMultipath,
	}.Normalize()
}

// BuildBanner returns a human-readable summary string for NetworkManager UI banners.
func BuildBanner(info TunnelInfo) string {
	target := info.NodeIP
	if info.NodeName != "" {
		target = fmt.Sprintf("%s [%s]", info.NodeName, info.NodeIP)
	}
	if info.MultiHopLinks > 0 {
		return fmt.Sprintf("LagoFast Game %d: %s (multi-hop: %d links)", info.GameID, target, info.MultiHopLinks)
	}
	if info.NodeRTT > 0 {
		return fmt.Sprintf("LagoFast Game %d: %s (%s)", info.GameID, target, info.NodeRTT.Round(time.Millisecond))
	}
	return fmt.Sprintf("LagoFast Game %d: %s", info.GameID, target)
}

// BuildTunnelConfig constructs the QyProxy JSON configuration payload.
func BuildTunnelConfig(p TunnelConfigParams) map[string]interface{} {
	groupIDStr := "320"
	if p.GroupID > 0 {
		groupIDStr = strconv.Itoa(p.GroupID)
	}
	zoneFlag := strings.TrimSpace(p.ZoneFlag)
	if zoneFlag == "" {
		zoneFlag = defaultFallbackZoneFlag
	}
	tunName := strings.TrimSpace(p.TunName)
	if tunName == "" {
		tunName = tunnel.DefaultTunName
	}

	gameConfig := tunnel.BuildGameConfigWithKCP(p.AcctCustom, resolveKCPConfig(p.KCPMode, p.KCP, p.KCPTunnels, p.TCPMultipath))
	cfg := map[string]interface{}{
		"server": map[string]interface{}{
			"address": p.NodeIP,
			"port":    p.NodePort,
		},
		"client": map[string]interface{}{
			"protocol":    "UDP",
			"group_id":    groupIDStr,
			"login_token": p.Token,
			"username":    p.AccountName,
			"password":    p.PlainPwd,
			"client_type": 20,
			"eventId":     12345678,
			"sn":          "c7a544b6-7917-488b-b892-06b297b1028b",
			"mode":        1,
			"serverid":    p.ZoneID,
			"product_line": map[string]interface{}{
				"type":    "lagofast-android",
				"version": "2.2.0.0",
			},
			"select_zone_flag":   zoneFlag,
			"sessionSize":        0,
			"enableSpeedCounter": false,
			"ping_full_link":     false,
			"enableLwip":         true,
			"network_way":        "WIFI",
			"enableFineDivert":   false,
			"tunId":              tunName,
		},
		"gameinfo": map[string]interface{}{
			"game_id": p.GameID,
		},
		"divert": map[string]interface{}{
			"confVersion": "1.0",
			"apiVersion":  "1.0",
			"dns": map[string]interface{}{
				"defaultOutTag": "direct",
				"servers": []map[string]interface{}{
					{"outTag": "direct", "domains": []string{"*"}},
				},
			},
			"routing": map[string]interface{}{
				"defaultOutTag": zoneFlag,
				"rules":         []interface{}{},
			},
		},
		"customProfile": map[string]interface{}{
			"qyproxy_config": map[string]interface{}{
				"game_area": zoneFlag,
			},
			"qyproxy_game_config": gameConfig,
		},
	}
	if len(p.MultiLinks) > 0 {
		cfg["multiLink"] = p.MultiLinks
	}
	return cfg
}

// ActiveTunnel manages the lifecycle of a running LagoFast tunnel session.
type ActiveTunnel struct {
	info            TunnelInfo
	runCancel       context.CancelFunc
	engineStarted   bool
	goEngine        *goengine.Engine
	tunDev          *tunnel.Device
	bypassMu        sync.Mutex
	bypassCleanup   func()
	tunRouteCleanup func()
	marker          *tunnel.ScopeMarker
	cgroup          procscope.Mover
	statusMu        sync.Mutex
	status          LiveStatus
	scoperDone      chan struct{}
	kcpMonDone      chan struct{}
	roamDone        chan struct{}
	eventDone       chan struct{}
	doneCh          chan error
	closeOnce       sync.Once
	closeErr        error
}

func (t *ActiveTunnel) updateStatus(fn func(*LiveStatus)) {
	t.statusMu.Lock()
	fn(&t.status)
	t.status.UpdatedAt = time.Now()
	snap := t.status
	t.statusMu.Unlock()
	_ = WriteLiveStatus("", snap)
}

func (t *ActiveTunnel) emitDoneError(err error) {
	if err == nil {
		return
	}
	select {
	case t.doneCh <- err:
	default:
	}
}

// Info returns metadata describing the active session and network configuration.
func (t *ActiveTunnel) Info() TunnelInfo {
	return t.info
}

// Done emits a fatal runtime error if a background worker stops unexpectedly before Close.
func (t *ActiveTunnel) Done() <-chan error {
	return t.doneCh
}

// Close tears down process scoping, netfilter marks, routes, the QyProxy engine, and TUN cleanly.
func (t *ActiveTunnel) Close() error {
	t.closeOnce.Do(func() {
		if t.runCancel != nil {
			t.runCancel()
		}
		if t.engineStarted {
			tunnel.DefaultEngine.SetEventHandler(nil)
		}
		waitWorkers := func(ch <-chan struct{}, timeout time.Duration) {
			if ch == nil {
				return
			}
			select {
			case <-ch:
			case <-time.After(timeout):
			}
		}
		waitWorkers(t.kcpMonDone, 2*time.Second)
		waitWorkers(t.roamDone, 2*time.Second)
		waitWorkers(t.eventDone, 2*time.Second)
		waitWorkers(t.scoperDone, 2*time.Second)

		var errs []error
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if t.marker != nil {
			if err := t.marker.Cleanup(cleanupCtx); err != nil {
				errs = append(errs, fmt.Errorf("capture marker cleanup: %w", err))
			}
		}
		if t.tunRouteCleanup != nil {
			t.tunRouteCleanup()
		}
		if t.goEngine != nil {
			if err := t.goEngine.Close(); err != nil {
				errs = append(errs, fmt.Errorf("close go engine: %w", err))
			}
		}
		if t.engineStarted {
			tunnel.DefaultEngine.Stop()
			tunnel.DefaultEngine.SetBypassMark(0)
		}
		if t.tunDev != nil {
			if err := t.tunDev.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, fmt.Errorf("close tun device: %w", err))
			}
		}
		t.bypassMu.Lock()
		cleanupBypass := t.bypassCleanup
		t.bypassCleanup = nil
		t.bypassMu.Unlock()
		if cleanupBypass != nil {
			cleanupBypass()
		}
		if t.cgroup != nil {
			if err := t.cgroup.Release(); err != nil {
				errs = append(errs, fmt.Errorf("release game cgroup: %w", err))
			}
		}
		tunnel.RemoveActiveSubnets("")
		RemoveLiveStatus("")
		t.closeErr = errors.Join(errs...)
	})
	return t.closeErr
}

// Start plans routes/nodes, initializes QyProxy, configures the TUN device, and starts
// either game-only cgroup capture or split-tunnel main-table routing.
func Start(ctx context.Context, opts Options) (*ActiveTunnel, error) {
	if opts.GameID <= 0 {
		return nil, errors.New("booster: game_id is required")
	}
	if opts.Session == nil || opts.Session.Token == "" {
		return nil, errors.New("booster: active session token is required")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	logf := opts.Logf
	if logf == nil {
		logf = func(format string, args ...any) { fmt.Printf(format, args...) }
	}

	client := opts.Client
	if client == nil {
		client = api.NewClient("")
		client.SetToken(opts.Session.Token, opts.Session.UID)
		client.Account = opts.Session.Account
	}

	zoneID := opts.ZoneID
	if zoneID <= 0 && opts.GameID == 54758 {
		zoneID = 45983
	}
	tunName := strings.TrimSpace(opts.TunName)
	if tunName == "" {
		tunName = tunnel.DefaultTunName
	}
	mtu := opts.MTU
	if mtu <= 0 {
		mtu = tunnel.DefaultMTU
	}
	mhMaxLinks := opts.MultiHopMaxLinks
	if mhMaxLinks < 0 {
		mhMaxLinks = 2
	}

	mode := opts.Capture
	if mode == "" {
		mode = CaptureGame
	}
	kcpCfg := resolveKCPConfig(opts.KCPMode, opts.KCP, opts.KCPTunnels, opts.TCPMultipath)
	tcpMPMode, tcpSessions, udpSessions := kcpCfg.EffectiveTCPMultipath()

	type acctResult struct {
		detail *model.AcctDetailAllResponse
		err    error
	}
	type subnetResult struct {
		cidrs []string
		err   error
	}
	type candResult struct {
		nodes []model.NodeItem
		err   error
	}

	acctCh := make(chan acctResult, 1)
	subnetCh := make(chan subnetResult, 1)
	candCh := make(chan candResult, 1)
	mhCh := make(chan *api.MultiHopPlan, 1)

	go func() {
		d, err := client.GetAcctDetailAll(opts.GameID, zoneID)
		acctCh <- acctResult{d, err}
	}()
	go func() {
		c, err := client.GetGameRoutingSubnets(opts.GameID, zoneID)
		subnetCh <- subnetResult{c, err}
	}()
	go func() {
		n, err := client.GetGameNodesForZone(opts.GameID, zoneID)
		candCh <- candResult{n, err}
	}()
	if mhMaxLinks > 0 && zoneID > 0 {
		go func() {
			plan, err := client.PlanMultiHopLinks(opts.GameID, zoneID, mhMaxLinks)
			if err != nil {
				logf("[LagoFast] Multi-hop unavailable, using single relay: %v\n", err)
			}
			mhCh <- plan
		}()
	} else {
		mhCh <- nil
	}

	var mhPlan *api.MultiHopPlan
	mhTimer := time.NewTimer(defaultMultiHopTimeout)
	select {
	case mhPlan = <-mhCh:
		mhTimer.Stop()
	case <-mhTimer.C:
		logf("[LagoFast] Multi-hop planning timed out, using single relay\n")
	case <-ctx.Done():
		mhTimer.Stop()
		return nil, ctx.Err()
	}

	var candRes candResult
	select {
	case candRes = <-candCh:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	candidateNodes, candidateErr := candRes.nodes, candRes.err

	nodeIP := strings.TrimSpace(opts.NodeIP)
	if strings.EqualFold(nodeIP, "auto") {
		nodeIP = ""
	}
	nodePort := defaultFallbackNodePort
	nodeName := ""
	groupID := 320
	var nodeRTT time.Duration

	if nodeIP != "" {
		nodeName = "Configured-Node"
		logf("[LagoFast] Using configured relay node: %s\n", nodeIP)
	} else if mhPlan != nil && len(mhPlan.Links) > 0 {
		logf("[LagoFast] Multi-hop active (%d links); skipping single-relay UDP benchmark\n", len(mhPlan.Links))
		if candidateErr == nil && len(candidateNodes) > 0 {
			nodeIP = candidateNodes[0].NodeIP
			nodePort = candidateNodes[0].Port
			nodeName = candidateNodes[0].NodeName
			if candidateNodes[0].GroupID > 0 {
				groupID = candidateNodes[0].GroupID
			}
		}
	} else {
		var bestNode *model.NodeItem
		var nodeErr error
		if zoneID > 0 {
			logf("[LagoFast] Benchmarking relay nodes (Game ID %d, Zone ID %d)...\n", opts.GameID, zoneID)
			bestNode, nodeRTT, nodeErr = client.SelectOptimalNodeForZone(opts.GameID, zoneID)
			if nodeErr != nil {
				logf("[LagoFast] Zone node benchmark warning: %v, falling back to global\n", nodeErr)
				bestNode, nodeRTT, nodeErr = client.SelectOptimalNode(opts.GameID)
			}
		} else {
			logf("[LagoFast] Benchmarking relay nodes (Game ID %d)...\n", opts.GameID)
			bestNode, nodeRTT, nodeErr = client.SelectOptimalNode(opts.GameID)
		}
		if nodeErr != nil {
			logf("[LagoFast] Node benchmark warning: %v\n", nodeErr)
		} else if bestNode != nil {
			nodeIP = bestNode.NodeIP
			nodePort = bestNode.Port
			nodeName = bestNode.NodeName
			if bestNode.GroupID > 0 {
				groupID = bestNode.GroupID
			}
			logf("[LagoFast] Selected optimal node: %s (%s:%d) [RTT: %v]\n", bestNode.NodeName, bestNode.NodeIP, bestNode.Port, nodeRTT)
		}
	}

	if nodeIP == "" {
		nodeIP = defaultFallbackNodeIP
	}
	if nodePort <= 0 {
		nodePort = defaultFallbackNodePort
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	bypassSeen := make(map[string]struct{})
	var bypassCIDRs []string
	var bypassIPs []net.IP
	addBypass := func(raw string) {
		ip := net.ParseIP(strings.TrimSpace(raw)).To4()
		if ip == nil {
			return
		}
		s := ip.String()
		if _, ok := bypassSeen[s]; ok {
			return
		}
		bypassSeen[s] = struct{}{}
		bypassIPs = append(bypassIPs, ip)
		if s != nodeIP {
			bypassCIDRs = append(bypassCIDRs, s+"/32")
		}
	}
	addBypass(nodeIP)
	if candidateErr == nil {
		for _, cn := range candidateNodes {
			addBypass(cn.NodeIP)
		}
	}
	var mhSummaryParts []string
	if mhPlan != nil {
		for i, n := range mhPlan.Chosen {
			line := fmt.Sprintf("link %d: %s (%d hops, %s -> %s, %.1fms)",
				i+1, n.PublicIP, len(n.Path), n.LinkStart, n.LinkEnd, n.Delay)
			mhSummaryParts = append(mhSummaryParts, line)
			logf("[LagoFast] Multi-hop %s\n", line)
		}
		logf("[LagoFast] Multi-hop: %d links from %d reachable candidates\n", len(mhPlan.Links), mhPlan.Measured)
		for _, ip := range mhPlan.BypassIPs {
			addBypass(ip)
		}
	}

	runCtx, runCancel := context.WithCancel(ctx)
	active := &ActiveTunnel{
		runCancel: runCancel,
		doneCh:    make(chan error, 4),
		info: TunnelInfo{
			GameID:          opts.GameID,
			ZoneID:          zoneID,
			NodeIP:          nodeIP,
			NodePort:        nodePort,
			NodeName:        nodeName,
			NodeRTT:         nodeRTT,
			KCPMode:         kcpCfg.Mode,
			KCPTunnels:      kcpCfg.EffectiveTunnelCount(),
			TCPMultipath:    tcpMPMode,
			TCPSessions:     tcpSessions,
			UDPSessions:     udpSessions,
			TunName:         tunName,
			PrefixLen:       24,
			MTU:             mtu,
			MultiHopSummary: strings.Join(mhSummaryParts, "; "),
		},
	}
	if mhPlan != nil {
		active.info.MultiHopLinks = len(mhPlan.Links)
	}

	committed := false
	defer func() {
		if !committed {
			_ = active.Close()
		}
	}()

	if gwStr, gwDev, gwErr := tunnel.DefaultGateway(); gwErr == nil {
		active.info.GatewayIP = net.ParseIP(gwStr)
		active.info.GatewayIface = gwDev
	}
	cleanupBypass, routeErr := tunnel.SetupBypassRoutes(nodeIP, bypassCIDRs)
	bypassOK := (routeErr == nil)
	if routeErr != nil {
		logf("[LagoFast] Warning setting bypass routes: %v\n", routeErr)
	} else {
		active.bypassCleanup = cleanupBypass
	}

	var acctRes acctResult
	select {
	case acctRes = <-acctCh:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	accountName := opts.Session.Account
	plainPwd := defaultFallbackPwd
	zoneFlag := defaultFallbackZoneFlag
	var acctCustom map[string]interface{}
	if acctRes.err != nil {
		logf("[LagoFast] Warning: GetAcctDetailAll failed (%v), using default credentials\n", acctRes.err)
	} else if acctRes.detail != nil {
		acctCustom = acctRes.detail.CustomConfig
		if acctRes.detail.Auth.AccountName != "" {
			accountName = acctRes.detail.Auth.AccountName
		}
		if acctRes.detail.SelectAcctFlag != "" {
			zoneFlag = acctRes.detail.SelectAcctFlag
		}
		decrypted, decErr := api.DecryptAcctPassword(opts.Session.UID, acctRes.detail.Auth.AccountPwd)
		if decErr != nil {
			logf("[LagoFast] Warning: DecryptAcctPassword failed (%v), fallback to default\n", decErr)
		} else if decrypted != "" {
			plainPwd = decrypted
		}
	}

	var matcher *procscope.Matcher
	var scope tunnel.CgroupScope
	if mode == CaptureGame {
		matcher = ResolveCaptureMatcher(opts.GameID, opts.GameNames, opts.GamePaths)
		if matcher.Empty() {
			logf("[LagoFast] Warning: no game executable names or paths configured; capturing all processes\n")
			mode = CaptureAll
		}
	}
	active.info.CaptureMode = mode
	if mode == CaptureGame {
		active.info.CaptureNames = matcher.Names()
		active.info.CapturePaths = append([]string(nil), opts.GamePaths...)
		var cg procscope.Mover
		if slice, serr := procscope.NewSystemdSlice(""); serr == nil {
			cg = slice
		} else {
			logf("[LagoFast] Warning: %v; writing to the cgroup tree directly\n", serr)
			cg = procscope.NewCgroup("", "")
		}
		if err := cg.Ensure(); err != nil {
			_ = cg.Release()
			return nil, err
		}
		active.cgroup = cg
		active.info.CaptureGroup = cg.RelPath()
		scope = tunnel.CgroupScope{Path: cg.RelPath()}
		tunnel.DefaultEngine.SetBypassMark(tunnel.BypassSocketMark)
	} else {
		tunnel.DefaultEngine.SetBypassMark(0)
	}

	engineMode := strings.ToLower(strings.TrimSpace(opts.EngineMode))
	if engineMode == "" {
		engineMode = "native"
	}
	active.info.EngineMode = engineMode
	if engineMode == "go" {
		var subnetRes subnetResult
		select {
		case subnetRes = <-subnetCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		var combinedCIDRs []string
		if subnetRes.err != nil {
			logf("[LagoFast] Warning: dynamic routing subnets lookup failed: %v\n", subnetRes.err)
		} else {
			seen := make(map[string]bool, len(subnetRes.cidrs))
			for _, c := range subnetRes.cidrs {
				if !seen[c] {
					seen[c] = true
					combinedCIDRs = append(combinedCIDRs, c)
				}
			}
		}

		var targets []goengine.LinkTarget
		if mhPlan != nil && len(mhPlan.Chosen) > 0 {
			for _, ch := range mhPlan.Chosen {
				var ordered []api.HopPathEntry
				var entryPort int
				for _, p := range ch.Path {
					if p.IP == ch.PublicIP {
						ordered = append(ordered, p)
						if len(p.TCPPort) > 0 {
							entryPort = p.TCPPort[0]
						}
						break
					}
				}
				for _, p := range ch.Path {
					if p.IP != ch.PublicIP {
						ordered = append(ordered, p)
					}
				}
				if entryPort <= 0 {
					continue
				}
				var hops []qyproto.NodeInfo
				for i, p := range ordered {
					var port uint32
					if len(p.TCPPort) > 0 {
						port = uint32(p.TCPPort[0])
					}
					var bTCP, bUDP []uint32
					for _, tp := range p.TCPPort {
						bTCP = append(bTCP, uint32(tp))
					}
					for _, up := range p.UDPPort {
						bUDP = append(bUDP, uint32(up))
					}
					hops = append(hops, qyproto.NodeInfo{
						IP:             p.IP,
						Port:           port,
						Protocol:       1,
						Index:          uint32(i + 1),
						BackupTCPPorts: bTCP,
						BackupUDPPorts: bUDP,
					})
				}
				targets = append(targets, goengine.LinkTarget{
					EntryAddr: net.JoinHostPort(ch.PublicIP, strconv.Itoa(entryPort)),
					Hops:      hops,
				})
			}
		}
		if len(targets) == 0 {
			targets = []goengine.LinkTarget{{
				EntryAddr: net.JoinHostPort(nodeIP, strconv.Itoa(nodePort)),
				Hops: []qyproto.NodeInfo{{
					IP:             nodeIP,
					Port:           uint32(nodePort),
					Protocol:       1,
					Index:          1,
					BackupTCPPorts: []uint32{uint32(nodePort)},
				}},
			}}
		}

		now := time.Now()
		active.status = LiveStatus{
			Active:          true,
			GameID:          active.info.GameID,
			ZoneID:          active.info.ZoneID,
			NodeName:        active.info.NodeName,
			NodeIP:          active.info.NodeIP,
			RouteCount:      len(combinedCIDRs),
			MultiHopLinks:   len(targets),
			MultiHopSummary: active.info.MultiHopSummary,
			KCPMode:         string(active.info.KCPMode),
			KCPTunnels:      active.info.KCPTunnels,
			TCPMultipath:    string(active.info.TCPMultipath),
			CaptureMode:     string(active.info.CaptureMode),
			CaptureGroup:    active.info.CaptureGroup,
			EngineMode:      "go",
			EngineState:     "CONNECTING",
			StartedAt:       now,
			UpdatedAt:       now,
		}
		if active.info.GatewayIP != nil {
			active.status.GatewayIP = active.info.GatewayIP.String()
			active.status.GatewayIface = active.info.GatewayIface
		}

		var excludeIPs []string
		for _, ip := range bypassIPs {
			if ip != nil {
				excludeIPs = append(excludeIPs, ip.String())
			}
		}

		eng := goengine.New(goengine.Config{
			Links:        targets,
			Username:     accountName,
			Password:     plainPwd,
			AreaID:       uint32(zoneID),
			GameID:       strconv.Itoa(opts.GameID),
			ZoneFlag:     zoneFlag,
			BypassMark:   tunnel.BypassSocketMark,
			UseKCPForTCP: tcpMPMode == tunnel.TCPMultipathKCP,
			CgroupPath:   scope.Path,
			CIDRs:        combinedCIDRs,
			ExcludeIPs:   excludeIPs,
			Logf:         logf,
			OnStatus: func(state string, rttMs float64, activeLink string) {
				active.updateStatus(func(st *LiveStatus) {
					st.EngineState = state
					st.TunnelDelayMs = int(rttMs + 0.5)
					if activeLink != "" {
						st.NodeIP = activeLink
					}
				})
			},
		})
		if err := eng.Start(runCtx); err != nil {
			_ = eng.Close()
			return nil, fmt.Errorf("start pure-Go engine: %w", err)
		}
		active.goEngine = eng
		active.info.RouteCount = len(combinedCIDRs)
		active.info.ActiveCIDRs = combinedCIDRs
		active.updateStatus(func(st *LiveStatus) {
			st.EngineState = "CONNECTED"
		})

		if scope.Enabled() {
			scoper := &procscope.Scoper{Matcher: matcher, Cgroup: active.cgroup, Logf: logf}
			done := make(chan struct{})
			active.scoperDone = done
			go func() {
				defer close(done)
				if serr := scoper.Run(runCtx); serr != nil && runCtx.Err() == nil {
					active.doneCh <- serr
				}
			}()
		}
		committed = true
		return active, nil
	}

	tunDev, err := tunnel.OpenTun(tunName, mtu)
	if err != nil {
		return nil, fmt.Errorf("open TUN %s: %w", tunName, err)
	}
	active.tunDev = tunDev
	active.info.TunName = tunDev.Name
	active.info.MTU = tunDev.MTU

	var mhLinks []map[string]interface{}
	if mhPlan != nil {
		mhLinks = mhPlan.Links
	}
	tunnelCfg := BuildTunnelConfig(TunnelConfigParams{
		NodeIP:      nodeIP,
		NodePort:    nodePort,
		GroupID:     groupID,
		Token:       opts.Session.Token,
		AccountName: accountName,
		PlainPwd:    plainPwd,
		ZoneID:      zoneID,
		ZoneFlag:    zoneFlag,
		TunName:     tunDev.Name,
		GameID:      opts.GameID,
		AcctCustom:   acctCustom,
		KCP:          kcpCfg.Enabled(),
		KCPMode:      kcpCfg.Mode,
		KCPTunnels:   kcpCfg.TunnelCount,
		TCPMultipath: tcpMPMode,
		MultiLinks:   mhLinks,
	})
	cfgBytes, err := json.Marshal(tunnelCfg)
	if err != nil {
		return nil, fmt.Errorf("marshal tunnel config: %w", err)
	}

	if opts.OnEngineStarting != nil {
		opts.OnEngineStarting()
	}
	if err := tunnel.DefaultEngine.Init(""); err != nil {
		return nil, fmt.Errorf("init QyProxy engine: %w", err)
	}

	now := time.Now()
	active.status = LiveStatus{
		Active:          false,
		GameID:          active.info.GameID,
		ZoneID:          active.info.ZoneID,
		TunName:         active.info.TunName,
		MTU:             active.info.MTU,
		NodeName:        active.info.NodeName,
		NodeIP:          active.info.NodeIP,
		MultiHopLinks:   active.info.MultiHopLinks,
		MultiHopSummary: active.info.MultiHopSummary,
		KCPMode:         string(active.info.KCPMode),
		KCPTunnels:      active.info.KCPTunnels,
		TCPMultipath:    string(active.info.TCPMultipath),
		TCPSessions:     active.info.TCPSessions,
		UDPSessions:     active.info.UDPSessions,
		CaptureMode:     string(active.info.CaptureMode),
		CaptureGroup:    active.info.CaptureGroup,
		EngineState:     "CONNECTING",
		StartedAt:       now,
		UpdatedAt:       now,
	}
	if active.info.GatewayIP != nil {
		active.status.GatewayIP = active.info.GatewayIP.String()
		active.status.GatewayIface = active.info.GatewayIface
	}

	eventCh := make(chan tunnel.EngineEvent, 32)
	tunnel.DefaultEngine.SetEventHandler(func(ev tunnel.EngineEvent) {
		select {
		case eventCh <- ev:
		default:
		}
	})
	eventDone := make(chan struct{})
	active.eventDone = eventDone
	go func() {
		defer close(eventDone)
		for {
			select {
			case <-runCtx.Done():
				return
			case ev := <-eventCh:
				if ev.S2 == "CONNECTED" || ev.S2 == "CONNECTING" {
					state := ev.S2
					active.updateStatus(func(st *LiveStatus) {
						st.EngineState = state
					})
					continue
				}
				if snap, ok := tunnel.ParseDelayEvent(ev); ok {
					active.updateStatus(func(st *LiveStatus) {
						st.LocalDelayMs = snap.LocalDelayMs
						st.TunnelDelayMs = snap.TunnelDelayMs
						st.TunnelLossPct = snap.TunnelLossPct
					})
					continue
				}
				if reason, fatal := tunnel.ClassifyFatalEvent(ev); fatal {
					if runCtx.Err() == nil {
						logf("[LagoFast] Engine fatal event: %s\n", reason)
						if tunnel.IsAuthFailureEvent(ev) {
							active.emitDoneError(fmt.Errorf("%w: %s", ErrAuthFailed, reason))
						} else {
							active.emitDoneError(fmt.Errorf("engine %s", reason))
						}
					}
					return
				}
			}
		}
	}()

	active.engineStarted = true
	if err := tunnel.DefaultEngine.Start(string(cfgBytes), int(tunDev.File.Fd())); err != nil {
		tunnel.DefaultEngine.SetEventHandler(nil)
		return nil, fmt.Errorf("start QyProxy engine: %w", err)
	}

	if kcpCfg.Mode == tunnel.KCPModeAuto {
		monitorTargetIP := nodeIP
		assumeReachable := false
		if mhPlan != nil && len(mhPlan.Chosen) > 0 && mhPlan.Chosen[0].PublicIP != "" {
			monitorTargetIP = mhPlan.Chosen[0].PublicIP
			assumeReachable = true
		}
		monDone := make(chan struct{})
		active.kcpMonDone = monDone
		mon := &KCPMonitor{
			TargetIP:        monitorTargetIP,
			AssumeReachable: assumeReachable,
			PushFn: func(v, l float64) error {
				active.updateStatus(func(st *LiveStatus) {
					st.JitterMs = v
					st.MonitorLossPct = l
				})
				return tunnel.DefaultEngine.UpdateKCPMetrics(v, l)
			},
			Logf: logf,
		}
		go func() {
			defer close(monDone)
			mon.Run(runCtx)
		}()
	}

	if active.info.GatewayIP != nil && active.info.GatewayIface != "" {
		roamDone := make(chan struct{})
		active.roamDone = roamDone
		initGW := active.info.GatewayIP.String()
		initDev := active.info.GatewayIface
		watcher := &GatewayWatcher{
			Logf: logf,
			OnChange: func(oldGW, oldDev, newGW, newDev string) error {
				active.bypassMu.Lock()
				if active.bypassCleanup != nil {
					active.bypassCleanup()
				}
				active.bypassCleanup = tunnel.SetupBypassRoutesForGateway(nodeIP, bypassCIDRs, newGW, newDev)
				active.bypassMu.Unlock()
				active.updateStatus(func(st *LiveStatus) {
					st.GatewayIP = newGW
					st.GatewayIface = newDev
				})
				return nil
			},
		}
		go func() {
			defer close(roamDone)
			if rerr := watcher.Run(runCtx, initGW, initDev); rerr != nil && runCtx.Err() == nil {
				active.emitDoneError(rerr)
			}
		}()
	}

	localIP := net.ParseIP(defaultTunIPStr).To4()
	if err := tunDev.SetIP(localIP, net.CIDRMask(24, 32)); err != nil {
		logf("[LagoFast] Warning: failed to configure IP on %s: %v\n", tunDev.Name, err)
	}
	active.info.TunIP = localIP

	var subnetRes subnetResult
	select {
	case subnetRes = <-subnetCh:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	var combinedCIDRs []string
	if subnetRes.err != nil {
		logf("[LagoFast] Warning: dynamic routing subnets lookup failed: %v\n", subnetRes.err)
	} else {
		seen := make(map[string]bool, len(subnetRes.cidrs))
		for _, c := range subnetRes.cidrs {
			if !seen[c] {
				seen[c] = true
				combinedCIDRs = append(combinedCIDRs, c)
			}
		}
	}

	excludeIP := ""
	if !bypassOK {
		excludeIP = nodeIP
	}

	var activeCIDRs []string
	if scope.Enabled() {
		var cleanupTun func()
		activeCIDRs, cleanupTun, err = tunnel.SetupPolicyTunRoutes(
			tunDev.Name,
			excludeIP,
			tunnel.ScopeRouteTable,
			tunnel.ScopeRouteMark,
			tunnel.ScopeRulePriority,
			combinedCIDRs,
		)
		if err != nil {
			return nil, err
		}
		active.tunRouteCleanup = cleanupTun

		if err := tunnel.SetLooseReversePathFilter(tunDev.Name); err != nil {
			return nil, err
		}
		marker, merr := tunnel.NewScopeMarker("", scope, nil)
		if merr != nil {
			return nil, fmt.Errorf("init capture marker: %w", merr)
		}
		if err := marker.Install(ctx, bypassIPs, tunnel.ParseCIDRs(activeCIDRs)); err != nil {
			return nil, err
		}
		active.marker = marker

		scoper := &procscope.Scoper{Matcher: matcher, Cgroup: active.cgroup, Logf: logf}
		done := make(chan struct{})
		active.scoperDone = done
		go func() {
			defer close(done)
			if serr := scoper.Run(runCtx); serr != nil && runCtx.Err() == nil {
				active.doneCh <- serr
			}
		}()
	} else {
		var cleanupTun func()
		activeCIDRs, cleanupTun = tunnel.SetupTunRoutes(tunDev.Name, excludeIP, combinedCIDRs)
		active.tunRouteCleanup = cleanupTun
	}

	active.info.ActiveCIDRs = activeCIDRs
	active.info.RouteCount = len(activeCIDRs)
	if err := tunnel.WriteActiveSubnets("", activeCIDRs); err != nil {
		logf("[LagoFast] Warning writing active subnets file: %v\n", err)
	}
	active.updateStatus(func(st *LiveStatus) {
		st.Active = true
		st.TunIP = localIP.String()
		st.RouteCount = len(activeCIDRs)
		st.CaptureMode = string(active.info.CaptureMode)
		st.CaptureGroup = active.info.CaptureGroup
	})

	committed = true
	return active, nil
}
