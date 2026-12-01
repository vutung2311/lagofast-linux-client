package nm

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/lagofast/lagofast-vpn/pkg/api"
	"github.com/lagofast/lagofast-vpn/pkg/model"
	"github.com/lagofast/lagofast-vpn/pkg/tunnel"
)

const (
	DBusInterface  = "org.freedesktop.NetworkManager.VPN.Plugin"
	DBusObjectPath = "/org/freedesktop/NetworkManager/VPN/Plugin"
	DBusService    = "org.freedesktop.NetworkManager.lagofast"

	// NetworkManager VPN Service States (matching NMVpnServiceState in libnm)
	StateUnknown  uint32 = 0
	StateInit     uint32 = 1
	StateShutdown uint32 = 2
	StateStarting uint32 = 3
	StateStarted  uint32 = 4
	StateStopping uint32 = 5
	StateStopped  uint32 = 6

	// NetworkManager VPN Errors
	ErrorNone                   uint32 = 0
	ErrorUserCanceled           uint32 = 1
	ErrorDeviceFailed           uint32 = 2
	ErrorDeviceRemoved          uint32 = 3
	ErrorConfigFailed           uint32 = 4
	ErrorConfigUnavailable      uint32 = 5
	ErrorConnectionInvalid      uint32 = 6
	ErrorConnectionRemoved      uint32 = 7
	ErrorServiceStartFailed     uint32 = 8
	ErrorServiceStartTimeout    uint32 = 9
	ErrorServiceStopped         uint32 = 10
	ErrorServiceExecutionFailed uint32 = 11
)

type PluginService struct {
	mu    sync.Mutex
	conn  *dbus.Conn
	state atomic.Uint32
	// engineUsed is set once the QyProxy engine has been started; it cannot be
	// started again in the same process.
	engineUsed   atomic.Bool
	tunDev       *tunnel.Device
	apiClient    *api.Client
	session      *model.UserSession
	activeGame   *model.GameItem
	activeNode   *model.NodeItem
	routeCleanup func()
}

func NewPluginService() (*PluginService, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, fmt.Errorf("failed to connect to system bus: %w", err)
	}

	reply, err := conn.RequestName(DBusService, dbus.NameFlagDoNotQueue)
	if err != nil {
		return nil, fmt.Errorf("failed to request D-Bus name: %w", err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return nil, fmt.Errorf("name %s already taken", DBusService)
	}

	s := &PluginService{
		conn:      conn,
		apiClient: api.NewClient(""),
	}
	s.state.Store(StateInit)

	err = conn.Export(s, DBusObjectPath, DBusInterface)
	if err != nil {
		return nil, fmt.Errorf("failed to export D-Bus interface: %w", err)
	}

	return s, nil
}

func (s *PluginService) setState(state uint32) {
	s.state.Store(state)
	err1 := s.conn.Emit(DBusObjectPath, DBusInterface+".StateChanged", state)
	err2 := s.conn.Emit(DBusObjectPath, DBusInterface+".StateChange", state)
	if err1 != nil && err2 != nil {
		log.Printf("[D-Bus] Error emitting StateChanged/StateChange(%d): %v / %v", state, err1, err2)
	}
}

func (s *PluginService) cleanupResources() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupResourcesLocked()
}

func (s *PluginService) cleanupResourcesLocked() {
	tunnel.DefaultEngine.Stop()
	if s.tunDev != nil {
		_ = s.tunDev.Close()
		s.tunDev = nil
	}
	if s.routeCleanup != nil {
		s.routeCleanup()
		s.routeCleanup = nil
	}
	tunnel.RemoveActiveSubnets("")
}

func (s *PluginService) emitFailure(reason uint32) {
	s.setState(StateStopped)
	if err := s.conn.Emit(DBusObjectPath, DBusInterface+".Failure", reason); err != nil {
		log.Printf("[D-Bus] Error emitting Failure(%d): %v", reason, err)
	}
}

// vpnSetting reads a per-connection setting. NetworkManager delivers VPN
// settings nested inside the "vpn" section: plain keys under "data" (a{ss})
// and secret keys under "secrets" (a{ss}). A flat top-level string is still
// accepted for callers that pass one.
func vpnSetting(vpn map[string]dbus.Variant, key string) (string, bool) {
	for _, section := range []string{"data", "secrets"} {
		if m, ok := vpn[section].Value().(map[string]string); ok {
			if v, ok := m[key]; ok {
				return v, true
			}
		}
	}
	v, ok := vpn[key].Value().(string)
	return v, ok
}

// NeedSecrets is invoked by NetworkManager to determine if credentials are required
func (s *PluginService) NeedSecrets(connection map[string]map[string]dbus.Variant) (string, *dbus.Error) {
	log.Printf("[NM-LagoFast] Received NeedSecrets check from NetworkManager")
	session, err := model.LoadSession()
	if err != nil {
		vpnData, ok := connection["vpn"]
		if !ok {
			return "vpn", nil
		}
		token, _ := vpnSetting(vpnData, "token")
		pwd, _ := vpnSetting(vpnData, "password")
		if token == "" && pwd == "" {
			return "vpn", nil
		}
		return "", nil
	}

	if session == nil || session.Token == "" {
		return "vpn", nil
	}

	log.Printf("[NM-LagoFast] Valid local session found (UID: %s). No secrets needed.", session.UID)
	return "", nil
}

// ConnectInteractive is invoked when interactive secrets are provided
func (s *PluginService) ConnectInteractive(connection map[string]map[string]dbus.Variant, details map[string]dbus.Variant) *dbus.Error {
	return s.Connect(connection)
}

func setupBypassRoutes(nodeIP string, bypassCIDRs []string) (func(), error) {
	return tunnel.SetupBypassRoutes(nodeIP, bypassCIDRs)
}

func routeBatch(verb string, cidrs []string, gw, dev string) []string {
	return tunnel.RouteBatch(verb, cidrs, gw, dev)
}

// Connect is invoked by NetworkManager when initiating a VPN connection
func (s *PluginService) Connect(connection map[string]map[string]dbus.Variant) *dbus.Error {
	log.Printf("[NM-LagoFast] Received Connect request from NetworkManager")
	if s.engineUsed.Load() {
		// A request that raced ReleaseName in Disconnect; the engine would come up
		// without a working netif, so fail loudly and let NM start a new process.
		log.Printf("[NM-LagoFast] Refusing Connect: this service process already ran the engine")
		return dbus.NewError("org.freedesktop.NetworkManager.VPN.Error.ServiceStartFailed",
			[]interface{}{"service process already used; retry to start a fresh one"})
	}
	s.setState(StateStarting)

	vpnData, ok := connection["vpn"]
	if !ok {
		s.emitFailure(ErrorConnectionInvalid)
		return dbus.NewError("org.freedesktop.NetworkManager.VPN.Error.ConnectionInvalid", []interface{}{"missing vpn section"})
	}

	username, _ := vpnSetting(vpnData, "username")
	password, _ := vpnSetting(vpnData, "password")
	token, _ := vpnSetting(vpnData, "token")
	gameIDStr, _ := vpnSetting(vpnData, "game_id")

	log.Printf("[NM-LagoFast] Authenticating user %s...", username)
	if token != "" {
		// Resolve the token to a full session: the rest of Connect needs
		// s.session (Account for the engine, UID to decrypt the acct password).
		session, err := s.apiClient.LoginWithToken(token)
		if err != nil {
			log.Printf("[NM-LagoFast] Token login failed: %v", err)
			s.emitFailure(ErrorConfigFailed)
			return dbus.NewError("org.freedesktop.NetworkManager.VPN.Error.ConfigFailed", []interface{}{err.Error()})
		}
		s.session = session
		log.Printf("[NM-LagoFast] Authenticated with token, UID: %s", session.UID)
	} else if username != "" && password != "" {
		session, err := s.apiClient.Login(username, password)
		if err != nil {
			log.Printf("[NM-LagoFast] Login failed: %v", err)
			s.emitFailure(ErrorConfigFailed)
			return dbus.NewError("org.freedesktop.NetworkManager.VPN.Error.ConfigFailed", []interface{}{err.Error()})
		}
		s.session = session
		log.Printf("[NM-LagoFast] Authenticated successfully, UID: %s", session.UID)
	} else {
		// Attempt to load existing saved session (e.g. from Google OAuth)
		session, err := model.LoadSession()
		if err != nil || session == nil || session.Token == "" {
			log.Printf("[NM-LagoFast] No credentials provided and no active saved session found: %v", err)
			s.emitFailure(ErrorConfigUnavailable)
			return dbus.NewError("org.freedesktop.NetworkManager.VPN.Error.ConfigUnavailable", []interface{}{"No credentials provided and no saved session found. Please run 'lagofast login --google' first."})
		}
		s.session = session
		s.apiClient.SetToken(session.Token, session.UID)
		log.Printf("[NM-LagoFast] Loaded active saved session for account %s (UID: %s)", session.Account, session.UID)
	}

	gameID := 54758
	if gameIDStr != "" {
		parsedID, parseErr := strconv.Atoi(gameIDStr)
		if parseErr != nil {
			log.Printf("[NM-LagoFast] Invalid game_id %q, defaulting to %d", gameIDStr, gameID)
		} else {
			gameID = parsedID
		}
	}

	zoneID := 0
	if gameID == 54758 {
		zoneID = 45983
	}
	if zoneIDStr, ok := vpnSetting(vpnData, "zone_id"); ok && zoneIDStr != "" {
		if zid, err := strconv.Atoi(zoneIDStr); err == nil {
			zoneID = zid
		}
	}

	// Fetch metadata, routing subnets, and candidate nodes concurrently with
	// multi-hop planning. Avoid running the UDP relay benchmark until we know
	// whether multi-hop failed, so concurrent UDP and ICMP bursts don't add
	// queue jitter to each other on wlan0.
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
	go func() {
		d, err := s.apiClient.GetAcctDetailAll(gameID, zoneID)
		acctCh <- acctResult{d, err}
	}()
	go func() {
		c, err := s.apiClient.GetGameRoutingSubnets(gameID, zoneID)
		subnetCh <- subnetResult{c, err}
	}()
	go func() {
		n, err := s.apiClient.GetGameNodesForZone(gameID, zoneID)
		candCh <- candResult{n, err}
	}()

	multiHopMaxLinks := 2
	if v, ok := vpnSetting(vpnData, "multihop"); ok {
		switch v {
		case "off", "0", "false":
			multiHopMaxLinks = 0
		case "1":
			multiHopMaxLinks = 1
		}
	}
	kcpEnabled := true
	if v, ok := vpnSetting(vpnData, "kcp"); ok && (v == "off" || v == "0" || v == "false") {
		kcpEnabled = false
	}

	mhCh := make(chan *api.MultiHopPlan, 1)
	if multiHopMaxLinks > 0 && zoneID > 0 {
		go func() {
			plan, err := s.apiClient.PlanMultiHopLinks(gameID, zoneID, multiHopMaxLinks)
			if err != nil {
				log.Printf("[NM-LagoFast] Multi-hop unavailable, using single relay: %v", err)
			}
			mhCh <- plan
		}()
	} else {
		mhCh <- nil
	}

	var mhPlan *api.MultiHopPlan
	select {
	case mhPlan = <-mhCh:
	case <-time.After(15 * time.Second):
		log.Printf("[NM-LagoFast] Multi-hop planning timed out, using single relay")
	}

	candRes := <-candCh
	candidateNodes, candidateErr := candRes.nodes, candRes.err

	explicitNodeIP, _ := vpnSetting(vpnData, "node_ip")
	if explicitNodeIP != "" && explicitNodeIP != "auto" {
		log.Printf("[NM-LagoFast] Using explicit node IP from settings: %s", explicitNodeIP)
		s.activeNode = &model.NodeItem{
			NodeIP:   explicitNodeIP,
			Port:     9993,
			NodeName: "Configured-Node",
		}
	} else if mhPlan != nil && len(mhPlan.Links) > 0 {
		log.Printf("[NM-LagoFast] Multi-hop active (%d links); skipping single-relay UDP benchmark", len(mhPlan.Links))
		if candidateErr == nil && len(candidateNodes) > 0 {
			n := candidateNodes[0]
			s.activeNode = &n
		}
	} else if zoneID > 0 {
		log.Printf("[NM-LagoFast] Running smart multi-probe stability benchmark (Game ID %d, Zone ID %d)...", gameID, zoneID)
		bestNode, rtt, nodeErr := s.apiClient.SelectOptimalNodeForZone(gameID, zoneID)
		if nodeErr != nil {
			log.Printf("[NM-LagoFast] Zone node benchmark warning: %v, falling back to global", nodeErr)
			bestNode, rtt, nodeErr = s.apiClient.SelectOptimalNode(gameID)
		}
		if nodeErr != nil {
			log.Printf("[NM-LagoFast] Node benchmark warning: %v", nodeErr)
		} else {
			s.activeNode = bestNode
			log.Printf("[NM-LagoFast] Selected optimal node: %s (%s:%d) [RTT: %v]", bestNode.NodeName, bestNode.NodeIP, bestNode.Port, rtt)
		}
	} else {
		log.Printf("[NM-LagoFast] Benchmarking lowest latency relay node for Game ID %d...", gameID)
		bestNode, rtt, nodeErr := s.apiClient.SelectOptimalNode(gameID)
		if nodeErr != nil {
			log.Printf("[NM-LagoFast] Node benchmark warning: %v", nodeErr)
		} else {
			s.activeNode = bestNode
			log.Printf("[NM-LagoFast] Selected optimal node: %s (%s:%d) [RTT: %v]", bestNode.NodeName, bestNode.NodeIP, bestNode.Port, rtt)
		}
	}

	nodeIP := "43.153.212.197"
	nodePort := 9993
	if s.activeNode != nil {
		nodeIP = s.activeNode.NodeIP
		nodePort = s.activeNode.Port
	}

	var bypassCIDRs []string
	if candidateErr == nil {
		for _, cn := range candidateNodes {
			if cn.NodeIP != "" && cn.NodeIP != nodeIP {
				bypassCIDRs = append(bypassCIDRs, cn.NodeIP+"/32")
			}
		}
	}
	if mhPlan != nil {
		for i, n := range mhPlan.Chosen {
			log.Printf("[NM-LagoFast] Multi-hop link %d: entry %s, %d hops, %s -> %s, est. %.1f ms to game server",
				i+1, n.PublicIP, len(n.Path), n.LinkStart, n.LinkEnd, n.Delay)
		}
		log.Printf("[NM-LagoFast] Multi-hop: %d links from %d reachable candidates", len(mhPlan.Links), mhPlan.Measured)
		// Hop IPs must reach the physical gateway, never the tunnel.
		for _, ip := range mhPlan.BypassIPs {
			if ip != nodeIP {
				bypassCIDRs = append(bypassCIDRs, ip+"/32")
			}
		}
	}

	cleanupRoute, routeErr := setupBypassRoutes(nodeIP, bypassCIDRs)
	bypassOK := (routeErr == nil)
	if routeErr != nil {
		log.Printf("[NM-LagoFast] Warning setting host route: %v", routeErr)
	} else {
		s.routeCleanup = cleanupRoute
	}

	log.Printf("[NM-LagoFast] Fetching acceleration credentials for Game ID %d, Zone ID %d...", gameID, zoneID)
	accountName := s.session.Account
	plainPwd := "tposwy"
	zoneFlag := "sg"

	acctRes := <-acctCh
	acctDetail, detailErr := acctRes.detail, acctRes.err
	if detailErr != nil {
		log.Printf("[NM-LagoFast] Warning: GetAcctDetailAll failed (%v), using default credentials", detailErr)
	} else {
		if acctDetail.Auth.AccountName != "" {
			accountName = acctDetail.Auth.AccountName
		}
		if acctDetail.SelectAcctFlag != "" {
			zoneFlag = acctDetail.SelectAcctFlag
		}
		decrypted, decErr := api.DecryptAcctPassword(s.session.UID, acctDetail.Auth.AccountPwd)
		if decErr != nil {
			log.Printf("[NM-LagoFast] Warning: DecryptAcctPassword failed (%v), fallback to default", decErr)
		} else if decrypted != "" {
			plainPwd = decrypted
		}
	}

	// Create TUN interface
	tunDev, err := tunnel.OpenTun("lagofast0", tunnel.DefaultMTU)
	if err != nil {
		log.Printf("[NM-LagoFast] Failed to create TUN: %v", err)
		s.cleanupResources()
		s.emitFailure(ErrorDeviceFailed)
		return dbus.NewError("org.freedesktop.NetworkManager.VPN.Error.DeviceFailed", []interface{}{err.Error()})
	}
	s.mu.Lock()
	s.tunDev = tunDev
	s.mu.Unlock()

	groupIDStr := "320"
	if s.activeNode != nil && s.activeNode.GroupID > 0 {
		groupIDStr = fmt.Sprintf("%d", s.activeNode.GroupID)
	}

	var acctCustom map[string]interface{}
	if acctDetail != nil {
		acctCustom = acctDetail.CustomConfig
	}
	gameConfig := tunnel.BuildGameConfig(acctCustom, kcpEnabled)

	// Construct QyProxy tunnel configuration
	tunnelConfig := map[string]interface{}{
		"server": map[string]interface{}{
			"address": nodeIP,
			"port":    nodePort,
		},
		"client": map[string]interface{}{
			"protocol":    "UDP",
			"group_id":    groupIDStr,
			"login_token": s.session.Token,
			"username":    accountName,
			"password":    plainPwd,
			"client_type": 20,
			"eventId":     12345678,
			"sn":          "c7a544b6-7917-488b-b892-06b297b1028b",
			"mode":        1,
			"serverid":    zoneID,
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
			"tunId":              "lagofast0",
		},
		"gameinfo": map[string]interface{}{
			"game_id": gameID,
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

	if mhPlan != nil && len(mhPlan.Links) > 0 {
		tunnelConfig["multiLink"] = mhPlan.Links
	}

	cfgBytes, _ := json.Marshal(tunnelConfig)
	s.engineUsed.Store(true)
	if err := tunnel.DefaultEngine.Init(""); err != nil {
		log.Printf("[NM-LagoFast] Failed to initialize QyProxy engine: %v", err)
		s.cleanupResources()
		s.emitFailure(ErrorServiceStartFailed)
		return dbus.NewError("org.freedesktop.NetworkManager.VPN.Error.ServiceStartFailed", []interface{}{err.Error()})
	}
	log.Printf("[NM-LagoFast] Starting QyProxy tunnel engine on TUN fd %d...", int(tunDev.File.Fd()))
	if err := tunnel.DefaultEngine.Start(string(cfgBytes), int(tunDev.File.Fd())); err != nil {
		log.Printf("[NM-LagoFast] Failed to start QyProxy engine: %v", err)
		s.cleanupResources()
		s.emitFailure(ErrorServiceStartFailed)
		return dbus.NewError("org.freedesktop.NetworkManager.VPN.Error.ServiceStartFailed", []interface{}{err.Error()})
	}

	// Assign local IP (negotiated with QyProxy gateway)
	localIP := net.ParseIP("10.10.10.2")
	mask := net.CIDRMask(24, 32)
	_ = tunDev.SetIP(localIP, mask)
	dnsIP := net.ParseIP("8.8.8.8")

	// Assemble Subnet / CIDR routes dynamically from LagoFast REST API
	var routesList [][]uint32
	subnetRes := <-subnetCh
	cidrs, err := subnetRes.cidrs, subnetRes.err
	if err != nil {
		log.Printf("[NM-LagoFast] Dynamic routing subnets lookup failed: %v", err)
		cidrs = nil
	}
	seenCIDRs := make(map[string]bool)
	var combinedCIDRs []string
	for _, c := range cidrs {
		if !seenCIDRs[c] {
			seenCIDRs[c] = true
			combinedCIDRs = append(combinedCIDRs, c)
		}
	}
	log.Printf("[NM-LagoFast] Dynamically resolved %d routing subnets from LagoFast REST API for Game ID %d, Zone ID %d", len(combinedCIDRs), gameID, zoneID)
	nodeIPParsed := net.ParseIP(nodeIP)
	var activeCIDRs []string
	for _, cidr := range combinedCIDRs {
		ip, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if !bypassOK && nodeIPParsed != nil && ipnet.Contains(nodeIPParsed) {
			log.Printf("[NM-LagoFast] Excluding subnet %s containing relay node %s to avoid routing loop", cidr, nodeIP)
			continue
		}
		activeCIDRs = append(activeCIDRs, cidr)
		ones, _ := ipnet.Mask.Size()
		routesList = append(routesList, []uint32{
			ipToUint32(ip),
			uint32(ones),
			0, // Direct on-link route via tunDev without next-hop gateway
			uint32(50),
		})
	}
	if err := tunnel.WriteActiveSubnets("", activeCIDRs); err != nil {
		log.Printf("[NM-LagoFast] Warning writing active subnets file: %v", err)
	}

	ip4Config := map[string]dbus.Variant{
		"tundev":        dbus.MakeVariant(tunDev.Name),
		"internal-ip4":  dbus.MakeVariant(ipToUint32(localIP)),
		"external-ip4":  dbus.MakeVariant(ipToUint32(nodeIPParsed)),
		"address":       dbus.MakeVariant(ipToUint32(localIP)),
		"prefix":        dbus.MakeVariant(uint32(24)),
		"gateway":       dbus.MakeVariant(ipToUint32(nodeIPParsed)), // Set remote relay node as VPN gateway
		"dns":           dbus.MakeVariant([]uint32{ipToUint32(dnsIP)}),
		"mtu":           dbus.MakeVariant(uint32(tunDev.MTU)),
		"never-default": dbus.MakeVariant(true),
		"routes":        dbus.MakeVariant(routesList),
	}

	log.Printf("[NM-LagoFast] Emitting Ip4Config on device %s", tunDev.Name)
	err1 := s.conn.Emit(DBusObjectPath, DBusInterface+".Ip4Config", ip4Config)
	err2 := s.conn.Emit(DBusObjectPath, DBusInterface+".IP4Config", ip4Config)
	if err1 != nil {
		log.Printf("[NM-LagoFast] Notice emitting Ip4Config: %v", err1)
	}
	if err2 != nil {
		log.Printf("[NM-LagoFast] Notice emitting IP4Config: %v", err2)
	}
	if err1 != nil && err2 != nil {
		log.Printf("[NM-LagoFast] Error: failed to emit Ip4Config to NetworkManager: %v / %v", err1, err2)
		s.cleanupResources()
		s.emitFailure(ErrorConfigFailed)
		return dbus.NewError("org.freedesktop.NetworkManager.VPN.Error.ConfigFailed", []interface{}{fmt.Sprintf("failed to emit Ip4Config to NetworkManager: %v", err1)})
	}

	s.setState(StateStarted)
	log.Printf("[NM-LagoFast] VPN connection established successfully (Game ID: %d)", gameID)
	return nil
}

// Disconnect is invoked by NetworkManager to terminate the connection
func (s *PluginService) Disconnect() *dbus.Error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Load() == StateStopped {
		return nil
	}
	log.Printf("[NM-LagoFast] Received Disconnect request")
	s.setState(StateStopping)

	s.cleanupResourcesLocked()

	s.setState(StateStopped)
	log.Printf("[NM-LagoFast] Disconnected cleanly")
	// The QyProxy engine cannot be started twice in one process (lwIP netif_add
	// fails), so drop the bus name now: NM then spawns a fresh service for the
	// next Connect instead of handing it to this exiting process.
	if _, err := s.conn.ReleaseName(DBusService); err != nil {
		log.Printf("[NM-LagoFast] Failed to release %s: %v", DBusService, err)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		os.Exit(0)
	}()
	return nil
}

// SetConfig sets additional runtime plugin configurations
func (s *PluginService) SetConfig(config map[string]dbus.Variant) *dbus.Error {
	return nil
}

// SetIp4Config confirmation from NM
func (s *PluginService) SetIp4Config(config map[string]dbus.Variant) *dbus.Error {
	return nil
}

// SetIp6Config confirmation from NM
func (s *PluginService) SetIp6Config(config map[string]dbus.Variant) *dbus.Error {
	return nil
}

// SetFailure handles failure notifications
func (s *PluginService) SetFailure(reason string) *dbus.Error {
	s.emitFailure(ErrorConfigFailed)
	return nil
}

func (s *PluginService) Run() error {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	log.Printf("[NM-LagoFast] Service running on D-Bus (%s)", DBusService)
	<-sigChan
	log.Printf("[NM-LagoFast] Shutting down service")
	s.Disconnect()
	return nil
}

func ipToUint32(ip net.IP) uint32 {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(ip4)
}
