package tunnel

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultSubnetsFile is read by liblagofast_bind.so on process startup so
// LD_PRELOAD game sockets know the active game's dynamic CIDRs.
const DefaultSubnetsFile = "/run/lagofast/subnets"

// DefaultGateway returns the default IPv4 gateway IP and outgoing interface
// by reading /proc/net/route directly (choosing the lowest-metric UP+GATEWAY route).
func DefaultGateway() (gw, dev string, err error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", "", fmt.Errorf("open /proc/net/route: %w", err)
	}
	defer f.Close()
	return ParseDefaultGatewayFromProc(f)
}

// ParseDefaultGatewayFromProc parses /proc/net/route content and returns the
// lowest-metric default IPv4 gateway IP and interface name.
func ParseDefaultGatewayFromProc(r io.Reader) (gw, dev string, err error) {
	scanner := bufio.NewScanner(r)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return "", "", fmt.Errorf("read /proc/net/route header: %w", err)
		}
		return "", "", errors.New("empty /proc/net/route")
	}

	const rtfUpGateway = 0x3
	var (
		bestGW     string
		bestDev    string
		bestMetric uint64
		found      bool
	)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		if fields[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || (flags&rtfUpGateway) != rtfUpGateway {
			continue
		}
		gwVal, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil || gwVal == 0 {
			continue
		}
		var metric uint64
		if len(fields) >= 7 {
			m, err := strconv.ParseUint(fields[6], 10, 32)
			if err == nil {
				metric = m
			}
		}
		if !found || metric < bestMetric {
			ip := make(net.IP, net.IPv4len)
			binary.LittleEndian.PutUint32(ip, uint32(gwVal))
			bestGW = ip.String()
			bestDev = fields[0]
			bestMetric = metric
			found = true
		}
	}
	if err := scanner.Err(); err != nil {
		return "", "", fmt.Errorf("scan /proc/net/route: %w", err)
	}
	if !found {
		return "", "", errors.New("unable to determine default gateway")
	}
	return bestGW, bestDev, nil
}

// SetupBypassRoutes installs /32 host routes for nodeIP and bypassCIDRs via the
// physical default gateway and binds QyProxy's outbound sockets to that interface.
func SetupBypassRoutes(nodeIP string, bypassCIDRs []string) (func(), error) {
	gw, dev, err := DefaultGateway()
	if err != nil {
		return func() {}, err
	}

	DefaultEngine.SetBindInterface(dev)

	hosts := append([]string{nodeIP + "/32"}, bypassCIDRs...)
	runIPBatch(RouteBatch("replace", hosts, gw, dev))

	cleanup := func() {
		runIPBatch(RouteBatch("del", hosts, gw, dev))
	}
	return cleanup, nil
}

func filterValidTunCIDRs(nodeIP string, cidrs []string) []string {
	nodeIPParsed := net.ParseIP(nodeIP)
	var valid []string
	seen := make(map[string]bool, len(cidrs))
	for _, cidr := range cidrs {
		if seen[cidr] {
			continue
		}
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil || ipnet == nil || ipnet.IP.To4() == nil {
			continue
		}
		if nodeIPParsed != nil && ipnet.Contains(nodeIPParsed) {
			continue
		}
		seen[cidr] = true
		valid = append(valid, cidr)
	}
	return valid
}

// TunRouteBatch builds `ip -batch` lines for split-tunnel TUN routes.
// When table > 0, routes target that policy routing table instead of main.
// `quickack 1` is appended only on "replace" so deletions match clean specs.
func TunRouteBatch(verb, tunDev string, table int, cidrs []string) []string {
	lines := make([]string, 0, len(cidrs))
	suffix := ""
	if verb == "replace" {
		suffix = " quickack 1"
	}
	for _, cidr := range cidrs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			continue
		}
		if table > 0 {
			lines = append(lines, fmt.Sprintf("route %s %s dev %s table %d%s", verb, cidr, tunDev, table, suffix))
		} else {
			lines = append(lines, fmt.Sprintf("route %s %s dev %s metric 50%s", verb, cidr, tunDev, suffix))
		}
	}
	return lines
}

// SetupTunRoutes installs on-link split-tunnel routes on tunDev for all valid
// cidrs that do not contain nodeIP. Returns the installed CIDRs and a cleanup function.
func SetupTunRoutes(tunDev, nodeIP string, cidrs []string) ([]string, func()) {
	valid := filterValidTunCIDRs(nodeIP, cidrs)
	if len(valid) == 0 {
		return nil, func() {}
	}
	runIPBatch(TunRouteBatch("replace", tunDev, 0, valid))
	return valid, func() {
		runIPBatch(TunRouteBatch("del", tunDev, 0, valid))
	}
}

// PolicyRuleArgs returns the `ip rule` specification for fwmark policy routing.
func PolicyRuleArgs(mark, table, priority int) []string {
	return []string{
		"fwmark", fmt.Sprintf("0x%x", uint32(mark)),
		"lookup", strconv.Itoa(table),
		"priority", strconv.Itoa(priority),
	}
}

// SetupPolicyTunRoutes installs valid split-tunnel routes into policy routing
// table and adds `ip rule fwmark <mark> lookup <table> priority <priority>`.
func SetupPolicyTunRoutes(tunDev, nodeIP string, table, mark, priority int, cidrs []string) ([]string, func(), error) {
	if table == 0 || mark == 0 {
		return nil, func() {}, errors.New("tunnel: policy routes require non-zero table and mark")
	}
	valid := filterValidTunCIDRs(nodeIP, cidrs)
	if len(valid) > 0 {
		if err := runIPBatchErr(TunRouteBatch("replace", tunDev, table, valid)); err != nil {
			return nil, func() {}, fmt.Errorf("install policy tun routes: %w", err)
		}
	}

	spec := PolicyRuleArgs(mark, table, priority)
	_ = exec.Command("ip", append([]string{"rule", "del"}, spec...)...).Run()
	if out, err := exec.Command("ip", append([]string{"rule", "add"}, spec...)...).CombinedOutput(); err != nil {
		if len(valid) > 0 {
			runIPBatch(TunRouteBatch("del", tunDev, table, valid))
		}
		return nil, func() {}, fmt.Errorf("install policy rule: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	cleanup := func() {
		_ = exec.Command("ip", append([]string{"rule", "del"}, spec...)...).Run()
		if len(valid) > 0 {
			runIPBatch(TunRouteBatch("del", tunDev, table, valid))
		}
	}
	return valid, cleanup, nil
}

// RouteBatch builds `ip -batch` lines (no leading "ip") for one route verb.
// Entries are validated here because iproute2 aborts the entire batch on a
// parse error (even with -force), so one malformed IP from the API would
// otherwise silently skip every bypass route after it.
func RouteBatch(verb string, cidrs []string, gw, dev string) []string {
	lines := make([]string, 0, len(cidrs))
	suffix := ""
	if verb == "replace" {
		suffix = " quickack 1"
	}
	for _, cidr := range cidrs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			log.Printf("[LagoFast] Skipping invalid bypass route %q: %v", cidr, err)
			continue
		}
		lines = append(lines, fmt.Sprintf("route %s %s via %s dev %s%s", verb, cidr, gw, dev, suffix))
	}
	return lines
}

func runIPBatch(lines []string) {
	if err := runIPBatchErr(lines); err != nil {
		log.Printf("[LagoFast] %v", err)
	}
}

func runIPBatchErr(lines []string) error {
	if len(lines) == 0 {
		return nil
	}
	cmd := exec.Command("ip", "-force", "-batch", "-")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ip -batch reported errors (%v): %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// WriteActiveSubnets atomically writes the active game CIDRs (one per line) to
// path (default DefaultSubnetsFile) so liblagofast_bind.so can read them.
func WriteActiveSubnets(path string, cidrs []string) error {
	if path == "" {
		path = DefaultSubnetsFile
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	var b strings.Builder
	for _, c := range cidrs {
		if _, _, err := net.ParseCIDR(c); err != nil {
			continue
		}
		b.WriteString(c)
		b.WriteByte('\n')
	}
	f, err := os.CreateTemp(dir, ".subnets-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.WriteString(b.String()); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0644); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// RemoveActiveSubnets removes the active subnets file on disconnect.
func RemoveActiveSubnets(path string) {
	if path == "" {
		path = DefaultSubnetsFile
	}
	_ = os.Remove(path)
}

// BuildGameConfig constructs customProfile.qyproxy_game_config, merging any
// server-supplied settings, optionally enabling KCP + adaptive packet
// duplication, and pinning client-safety overrides.
func BuildGameConfig(acctCustom map[string]interface{}, kcpEnabled bool) map[string]interface{} {
	gameConfig := map[string]interface{}{
		"confuse":            7,
		"enableProxyModeDNS": false,
		"enableUdpTunnel":    true,
		"nat_open":           false,
	}
	if acctCustom != nil {
		if gc, ok := acctCustom["qyproxy_game_config"].(map[string]interface{}); ok {
			for k, v := range gc {
				gameConfig[k] = v
			}
		}
	}
	if kcpEnabled {
		gameConfig["enableTcpClose"] = true
		gameConfig["enableTcpTimeout"] = false
		gameConfig["enableKcp"] = true
		gameConfig["enableKcpFully"] = true
		gameConfig["enableKcpTunnel"] = true
		gameConfig["kcpDupRulers"] = map[string]interface{}{
			"fixedDup": 0,
			"rulers": []map[string]interface{}{
				{"delayVariance": 1.5, "lostRate": 2, "dup": 2},
				{"delayVariance": 5.5, "lostRate": 5, "dup": 3},
				{"delayVariance": 10.5, "lostRate": 10, "dup": 4},
				{"delayVariance": 80, "lostRate": 15, "dup": 5},
			},
		}
	}
	// For PC games connecting directly by IP rather than DNS fake-IP,
	// enableProxyModeDNS MUST be false so lwIP does not drop direct IP sessions.
	gameConfig["enableProxyModeDNS"] = false
	// DEBUG logging makes the native engine write synchronously from its packet
	// threads. Pin after merging; set LAGOFAST_NATIVE_DEBUG=1 to diagnose.
	gameConfig["log_level"] = NativeLogLevel()
	return gameConfig
}
