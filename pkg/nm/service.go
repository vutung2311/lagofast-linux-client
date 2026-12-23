package nm

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"github.com/godbus/dbus/v5/prop"
	"github.com/lagofast/lagofast-vpn/pkg/api"
	"github.com/lagofast/lagofast-vpn/pkg/booster"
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

	// Official NMVpnPluginFailure values from nm-vpn-dbus-interface.h.
	FailureLoginFailed   uint32 = 0
	FailureConnectFailed uint32 = 1
	FailureBadIPConfig   uint32 = 2

	defaultWWMGameID = 54758
	defaultWWMZoneID = 45983
)

type PluginService struct {
	conn     *dbus.Conn
	props    *prop.Properties
	busName  string
	persist  bool
	quitCh   chan struct{}
	quitOnce sync.Once
	// engineUsed is set once the QyProxy engine has been started; it cannot be
	// started again in the same process.
	engineUsed atomic.Bool

	mu            sync.Mutex
	state         uint32
	apiClient     *api.Client
	connectCancel context.CancelFunc
	connectDone   chan struct{}
	activeTunnel  *booster.ActiveTunnel
}

func NewPluginService(busName string, persist bool) (*PluginService, error) {
	if strings.TrimSpace(busName) == "" {
		busName = DBusService
	}

	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, fmt.Errorf("failed to connect to system bus: %w", err)
	}

	reply, err := conn.RequestName(busName, dbus.NameFlagDoNotQueue)
	if err != nil {
		closeConnLog(conn)
		return nil, fmt.Errorf("failed to request D-Bus name: %w", err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		closeConnLog(conn)
		return nil, fmt.Errorf("name %s already taken", busName)
	}

	s := &PluginService{
		conn:      conn,
		busName:   busName,
		persist:   persist,
		quitCh:    make(chan struct{}),
		state:     StateInit,
		apiClient: api.NewClient(""),
	}

	if err := conn.Export(s, DBusObjectPath, DBusInterface); err != nil {
		closeConnLog(conn)
		return nil, fmt.Errorf("failed to export D-Bus interface: %w", err)
	}

	propsSpec := prop.Map{
		DBusInterface: {
			"State": {
				Value:    StateInit,
				Writable: false,
				Emit:     prop.EmitTrue,
			},
		},
	}
	props, err := prop.Export(conn, DBusObjectPath, propsSpec)
	if err != nil {
		closeConnLog(conn)
		return nil, fmt.Errorf("failed to export D-Bus properties: %w", err)
	}
	s.props = props

	node := &introspect.Node{
		Name: string(DBusObjectPath),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			prop.IntrospectData,
			{
				Name:       DBusInterface,
				Methods:    introspect.Methods(s),
				Properties: props.Introspection(DBusInterface),
				Signals: []introspect.Signal{
					{Name: "StateChanged", Args: []introspect.Arg{{Name: "state", Type: "u"}}},
					{Name: "SecretsRequired", Args: []introspect.Arg{{Name: "message", Type: "s"}, {Name: "secrets", Type: "as"}}},
					{Name: "Config", Args: []introspect.Arg{{Name: "config", Type: "a{sv}"}}},
					{Name: "Ip4Config", Args: []introspect.Arg{{Name: "ip4config", Type: "a{sv}"}}},
					{Name: "Ip6Config", Args: []introspect.Arg{{Name: "ip6config", Type: "a{sv}"}}},
					{Name: "LoginBanner", Args: []introspect.Arg{{Name: "banner", Type: "s"}}},
					{Name: "Failure", Args: []introspect.Arg{{Name: "reason", Type: "u"}}},
				},
			},
		},
	}
	if err := conn.Export(introspect.NewIntrospectable(node), DBusObjectPath, "org.freedesktop.DBus.Introspectable"); err != nil {
		closeConnLog(conn)
		return nil, fmt.Errorf("failed to export D-Bus introspection: %w", err)
	}

	return s, nil
}

func closeConnLog(conn *dbus.Conn) {
	if conn == nil {
		return
	}
	if err := conn.Close(); err != nil {
		log.Printf("[D-Bus] Warning closing system bus connection: %v", err)
	}
}

func (s *PluginService) emitState(state uint32) {
	if s.props != nil {
		s.props.SetMust(DBusInterface, "State", state)
	}
	if s.conn == nil {
		return
	}
	if err := s.conn.Emit(DBusObjectPath, DBusInterface+".StateChanged", state); err != nil {
		log.Printf("[D-Bus] Error emitting StateChanged(%d): %v", state, err)
	}
}

func (s *PluginService) emitFailure(reason uint32) {
	s.emitState(StateStopped)
	if s.conn == nil {
		return
	}
	if err := s.conn.Emit(DBusObjectPath, DBusInterface+".Failure", reason); err != nil {
		log.Printf("[D-Bus] Error emitting Failure(%d): %v", reason, err)
	}
}

func (s *PluginService) releaseAndQuit(delay time.Duration) {
	if s.persist && !s.engineUsed.Load() {
		return
	}
	// The QyProxy engine cannot be started twice in one process (lwIP netif_add
	// fails), so drop the bus name before exiting: NM then spawns a fresh
	// service for the next Connect instead of handing it to this exiting process.
	if s.conn != nil && s.busName != "" {
		if _, err := s.conn.ReleaseName(s.busName); err != nil {
			log.Printf("[NM-LagoFast] Failed to release %s: %v", s.busName, err)
		}
	}
	go func() {
		time.Sleep(delay)
		s.quitOnce.Do(func() {
			close(s.quitCh)
		})
	}()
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

// NewSecrets accepts updated NetworkManager secrets as a no-op.
func (s *PluginService) NewSecrets(connection map[string]map[string]dbus.Variant) *dbus.Error {
	return nil
}

// ConnectInteractive is invoked when interactive secrets are provided
func (s *PluginService) ConnectInteractive(connection map[string]map[string]dbus.Variant, details map[string]dbus.Variant) *dbus.Error {
	return s.Connect(connection)
}

func routeBatch(verb string, cidrs []string, gw, dev string) []string {
	return tunnel.RouteBatch(verb, cidrs, gw, dev)
}

func splitSemicolonList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ";") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

type vpnProfile struct {
	Username string
	Password string
	Token    string
	Options  booster.Options
}

func parseVPNOptions(connection map[string]map[string]dbus.Variant) (vpnProfile, error) {
	vpnData, ok := connection["vpn"]
	if !ok {
		return vpnProfile{}, errors.New("missing vpn section")
	}

	username, _ := vpnSetting(vpnData, "username")
	password, _ := vpnSetting(vpnData, "password")
	token, _ := vpnSetting(vpnData, "token")

	gameID := defaultWWMGameID
	if rawGID, ok := vpnSetting(vpnData, "game_id"); ok && strings.TrimSpace(rawGID) != "" {
		parsedID, err := strconv.Atoi(strings.TrimSpace(rawGID))
		if err != nil || parsedID <= 0 {
			return vpnProfile{}, fmt.Errorf("invalid game_id %q", rawGID)
		}
		gameID = parsedID
	}

	zoneID := 0
	if gameID == defaultWWMGameID {
		zoneID = defaultWWMZoneID
	}
	if rawZID, ok := vpnSetting(vpnData, "zone_id"); ok && strings.TrimSpace(rawZID) != "" {
		zid, err := strconv.Atoi(strings.TrimSpace(rawZID))
		if err != nil || zid < 0 {
			return vpnProfile{}, fmt.Errorf("invalid zone_id %q", rawZID)
		}
		zoneID = zid
	}

	nodeIP, _ := vpnSetting(vpnData, "node_ip")
	nodeIP = strings.TrimSpace(nodeIP)

	multiHopMaxLinks := 4
	if rawMH, ok := vpnSetting(vpnData, "multihop"); ok {
		switch strings.ToLower(strings.TrimSpace(rawMH)) {
		case "off", "0", "false", "no":
			multiHopMaxLinks = 0
		case "1":
			multiHopMaxLinks = 1
		case "2":
			multiHopMaxLinks = 2
		case "", "auto", "on", "true", "yes":
			multiHopMaxLinks = 4
		default:
			if n, err := strconv.Atoi(strings.TrimSpace(rawMH)); err == nil && n > 0 {
				multiHopMaxLinks = n
			} else {
				return vpnProfile{}, fmt.Errorf("invalid multihop %q", rawMH)
			}
		}
	}

	kcpMode := tunnel.KCPModeAuto
	if rawKCP, ok := vpnSetting(vpnData, "kcp"); ok {
		parsedKCP, err := tunnel.ParseKCPMode(rawKCP)
		if err != nil {
			return vpnProfile{}, err
		}
		kcpMode = parsedKCP
	}

	kcpTunnels := 0
	if rawKT, ok := vpnSetting(vpnData, "kcp_tunnels"); ok && strings.TrimSpace(rawKT) != "" {
		parsedKT, err := strconv.Atoi(strings.TrimSpace(rawKT))
		if err != nil || parsedKT < tunnel.MinKCPTunnelCount || parsedKT > tunnel.MaxKCPTunnelCount {
			return vpnProfile{}, fmt.Errorf("invalid kcp_tunnels %q (expected %d-%d)", rawKT, tunnel.MinKCPTunnelCount, tunnel.MaxKCPTunnelCount)
		}
		kcpTunnels = parsedKT
	}

	var tcpMultipath tunnel.TCPMultipathMode
	if rawTMP, ok := vpnSetting(vpnData, "tcp_multipath"); ok && strings.TrimSpace(rawTMP) != "" {
		parsedTMP, err := tunnel.ParseTCPMultipathMode(rawTMP)
		if err != nil {
			return vpnProfile{}, err
		}
		tcpMultipath = parsedTMP
	}

	rawCapture, _ := vpnSetting(vpnData, "capture")
	capture, err := booster.ParseCaptureMode(rawCapture)
	if err != nil {
		return vpnProfile{}, err
	}
	rawNames, _ := vpnSetting(vpnData, "game_names")
	rawPaths, _ := vpnSetting(vpnData, "game_paths")

	tunName, _ := vpnSetting(vpnData, "tun_name")
	tunName = strings.TrimSpace(tunName)
	if tunName == "" {
		tunName = tunnel.DefaultTunName
	}

	mtu := tunnel.DefaultMTU
	if rawMTU, ok := vpnSetting(vpnData, "mtu"); ok && strings.TrimSpace(rawMTU) != "" {
		parsedMTU, err := strconv.Atoi(strings.TrimSpace(rawMTU))
		if err != nil || parsedMTU < 576 || parsedMTU > 9000 {
			return vpnProfile{}, fmt.Errorf("invalid mtu %q", rawMTU)
		}
		mtu = parsedMTU
	}

	return vpnProfile{
		Username: strings.TrimSpace(username),
		Password: password,
		Token:    strings.TrimSpace(token),
		Options: booster.Options{
			GameID:           gameID,
			ZoneID:           zoneID,
			NodeIP:           nodeIP,
			TunName:          tunName,
			MTU:              mtu,
			MultiHopMaxLinks: multiHopMaxLinks,
			KCP:              kcpMode != tunnel.KCPModeOff,
			KCPMode:          kcpMode,
			KCPTunnels:       kcpTunnels,
			TCPMultipath:     tcpMultipath,
			Capture:          capture,
			GameNames:        splitSemicolonList(rawNames),
			GamePaths:        splitSemicolonList(rawPaths),
			Logf:             log.Printf,
		},
	}, nil
}

func buildNMConfigs(info booster.TunnelInfo) (map[string]dbus.Variant, map[string]dbus.Variant) {
	extGW := net.ParseIP(info.NodeIP).To4()
	if extGW == nil {
		extGW = net.IPv4(43, 153, 212, 197).To4()
	}
	tunIP := info.TunIP.To4()
	if tunIP == nil {
		tunIP = net.IPv4(10, 10, 10, 2).To4()
	}
	prefix := uint32(info.PrefixLen)
	if prefix == 0 {
		prefix = 24
	}
	mtu := uint32(info.MTU)
	if mtu == 0 {
		mtu = tunnel.DefaultMTU
	}
	tunName := info.TunName
	if tunName == "" {
		tunName = tunnel.DefaultTunName
	}

	cfg := map[string]dbus.Variant{
		"tundev":      dbus.MakeVariant(tunName),
		"gateway":     dbus.MakeVariant(ipToUint32(extGW)),
		"mtu":         dbus.MakeVariant(mtu),
		"has-ip4":     dbus.MakeVariant(true),
		"has-ip6":     dbus.MakeVariant(false),
		"can-persist": dbus.MakeVariant(true),
		"banner":      dbus.MakeVariant(booster.BuildBanner(info)),
	}
	ip4 := map[string]dbus.Variant{
		"tundev":          dbus.MakeVariant(tunName),
		"address":         dbus.MakeVariant(ipToUint32(tunIP)),
		"prefix":          dbus.MakeVariant(prefix),
		"gateway":         dbus.MakeVariant(ipToUint32(extGW)),
		"mtu":             dbus.MakeVariant(mtu),
		"never-default":   dbus.MakeVariant(true),
		"preserve-routes": dbus.MakeVariant(true),
	}
	return cfg, ip4
}

// Connect starts the LagoFast tunnel asynchronously and emits Config/Ip4Config on D-Bus.
func (s *PluginService) Connect(connection map[string]map[string]dbus.Variant) *dbus.Error {
	log.Printf("[NM-LagoFast] Received Connect request from NetworkManager")
	if s.engineUsed.Load() {
		// A request that raced ReleaseName in Disconnect; the engine would come up
		// without a working netif, so fail loudly and let NM start a new process.
		log.Printf("[NM-LagoFast] Refusing Connect: this service process already ran the engine")
		return dbus.NewError("org.freedesktop.NetworkManager.VPN.Error.ServiceStartFailed",
			[]interface{}{"service process already used; retry to start a fresh one"})
	}

	s.mu.Lock()
	switch s.state {
	case StateStarting:
		s.mu.Unlock()
		return dbus.NewError("org.freedesktop.NetworkManager.VPN.Error.StartingInProgress", nil)
	case StateStarted:
		s.mu.Unlock()
		return dbus.NewError("org.freedesktop.NetworkManager.VPN.Error.AlreadyStarted", nil)
	case StateStopping:
		s.mu.Unlock()
		return dbus.NewError("org.freedesktop.NetworkManager.VPN.Error.StoppingInProgress", nil)
	}

	profile, err := parseVPNOptions(connection)
	if err != nil {
		s.state = StateStopped
		s.mu.Unlock()
		log.Printf("[NM-LagoFast] Invalid VPN configuration: %v", err)
		s.emitFailure(FailureBadIPConfig)
		s.releaseAndQuit(200 * time.Millisecond)
		return dbus.NewError("org.freedesktop.NetworkManager.VPN.Error.BadArguments", []interface{}{err.Error()})
	}

	connectCtx, connectCancel := context.WithCancel(context.Background())
	connectDone := make(chan struct{})
	s.state = StateStarting
	s.connectCancel = connectCancel
	s.connectDone = connectDone
	s.mu.Unlock()

	s.emitState(StateStarting)
	go s.runConnect(connectCtx, connectDone, profile)
	return nil
}

func (s *PluginService) resolveSession(profile vpnProfile) (*model.UserSession, error) {
	if profile.Token != "" {
		session, err := s.apiClient.LoginWithToken(profile.Token)
		if err != nil {
			return nil, fmt.Errorf("token login failed: %w", err)
		}
		return session, nil
	}
	if profile.Username != "" && profile.Password != "" {
		session, err := s.apiClient.Login(profile.Username, profile.Password)
		if err != nil {
			return nil, fmt.Errorf("login failed: %w", err)
		}
		return session, nil
	}
	session, err := model.LoadSession()
	if err != nil || session == nil || session.Token == "" {
		return nil, errors.New("no credentials provided and no saved session found; please run 'lagofast login'")
	}
	s.apiClient.SetToken(session.Token, session.UID)
	s.apiClient.Account = session.Account
	return session, nil
}

func (s *PluginService) runConnect(connectCtx context.Context, connectDone chan struct{}, profile vpnProfile) {
	defer close(connectDone)

	if connectCtx.Err() != nil {
		return
	}

	sess, err := s.resolveSession(profile)
	if err != nil {
		if connectCtx.Err() != nil {
			return
		}
		log.Printf("[NM-LagoFast] Authentication failed: %v", err)
		s.mu.Lock()
		if s.state == StateStarting {
			s.state = StateStopped
		}
		s.connectCancel = nil
		s.connectDone = nil
		s.mu.Unlock()

		s.emitFailure(FailureLoginFailed)
		s.releaseAndQuit(200 * time.Millisecond)
		return
	}
	log.Printf("[NM-LagoFast] Authenticated UID: %s (Account: %s)", sess.UID, sess.Account)

	if connectCtx.Err() != nil {
		return
	}

	opts := profile.Options
	opts.Client = s.apiClient
	opts.Session = sess
	opts.OnEngineStarting = func() {
		s.engineUsed.Store(true)
	}

	active, err := booster.Start(connectCtx, opts)
	if err != nil {
		if connectCtx.Err() != nil {
			log.Printf("[NM-LagoFast] Connection attempt canceled during shutdown")
			return
		}
		log.Printf("[NM-LagoFast] Tunnel startup failed: %v", err)

		s.mu.Lock()
		if s.state == StateStarting {
			s.state = StateStopped
		}
		s.connectCancel = nil
		s.connectDone = nil
		s.mu.Unlock()

		s.emitFailure(FailureConnectFailed)
		s.releaseAndQuit(200 * time.Millisecond)
		return
	}

	if connectCtx.Err() != nil {
		_ = active.Close()
		return
	}

	s.mu.Lock()
	if s.state != StateStarting {
		s.mu.Unlock()
		_ = active.Close()
		return
	}
	s.activeTunnel = active
	s.mu.Unlock()

	info := active.Info()
	log.Printf("[NM-LagoFast] TUN %s (%s/%d MTU %d) routes=%d capture=%s node=%s:%d",
		info.TunName, info.TunIP, info.PrefixLen, info.MTU, info.RouteCount,
		info.CaptureMode, info.NodeIP, info.NodePort)

	cfg, ip4 := buildNMConfigs(info)
	if err := s.conn.Emit(DBusObjectPath, DBusInterface+".Config", cfg); err != nil {
		log.Printf("[NM-LagoFast] Error emitting Config: %v", err)
		s.failActiveConnect(active, FailureBadIPConfig)
		return
	}
	if err := s.conn.Emit(DBusObjectPath, DBusInterface+".Ip4Config", ip4); err != nil {
		log.Printf("[NM-LagoFast] Error emitting Ip4Config: %v", err)
		s.failActiveConnect(active, FailureBadIPConfig)
		return
	}

	s.mu.Lock()
	if s.state == StateStarting {
		s.state = StateStarted
	}
	s.mu.Unlock()

	s.emitState(StateStarted)
	log.Printf("[NM-LagoFast] VPN connection established successfully (Game ID: %d)", info.GameID)

	go s.watchActiveTunnel(active)
}

func (s *PluginService) failActiveConnect(active *booster.ActiveTunnel, reason uint32) {
	s.mu.Lock()
	if s.activeTunnel == active {
		s.activeTunnel = nil
	}
	s.state = StateStopped
	s.mu.Unlock()

	if err := active.Close(); err != nil {
		log.Printf("[NM-LagoFast] Warning closing failed tunnel: %v", err)
	}
	s.emitFailure(reason)
	s.releaseAndQuit(200 * time.Millisecond)
}

func (s *PluginService) watchActiveTunnel(active *booster.ActiveTunnel) {
	ferr := <-active.Done()
	if ferr == nil {
		return
	}
	s.mu.Lock()
	isCurrent := s.activeTunnel == active && s.state == StateStarted
	if isCurrent {
		s.activeTunnel = nil
		s.state = StateStopped
	}
	s.mu.Unlock()
	if !isCurrent {
		return
	}

	log.Printf("[NM-LagoFast] Runtime tunnel error: %v", ferr)
	if err := active.Close(); err != nil {
		log.Printf("[NM-LagoFast] Warning closing failed runtime tunnel: %v", err)
	}
	reason := FailureConnectFailed
	if errors.Is(ferr, booster.ErrAuthFailed) {
		reason = FailureLoginFailed
	}
	s.emitFailure(reason)
	s.releaseAndQuit(200 * time.Millisecond)
}

// Disconnect is invoked by NetworkManager to terminate the connection
func (s *PluginService) Disconnect() *dbus.Error {
	log.Printf("[NM-LagoFast] Received Disconnect request")

	s.mu.Lock()
	if s.state == StateStopped {
		s.mu.Unlock()
		s.releaseAndQuit(200 * time.Millisecond)
		return nil
	}
	s.state = StateStopping
	cancel := s.connectCancel
	done := s.connectDone
	s.mu.Unlock()

	s.emitState(StateStopping)

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}

	s.mu.Lock()
	active := s.activeTunnel
	s.activeTunnel = nil
	s.connectCancel = nil
	s.connectDone = nil
	s.state = StateStopped
	s.mu.Unlock()

	if active != nil {
		if err := active.Close(); err != nil {
			log.Printf("[NM-LagoFast] Warning during tunnel cleanup: %v", err)
		}
	}

	s.emitState(StateStopped)
	log.Printf("[NM-LagoFast] Disconnected cleanly")
	s.releaseAndQuit(200 * time.Millisecond)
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
	s.emitFailure(FailureConnectFailed)
	return nil
}

// Run blocks until a termination signal is received or non-persistent Disconnect completes.
func (s *PluginService) Run() error {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigChan)

	log.Printf("[NM-LagoFast] Service running on D-Bus (%s)", s.busName)
	select {
	case <-sigChan:
		log.Printf("[NM-LagoFast] Signal received, shutting down")
		s.Disconnect()
		return nil
	case <-s.quitCh:
		return nil
	}
}

func ipToUint32(ip net.IP) uint32 {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(ip4)
}
