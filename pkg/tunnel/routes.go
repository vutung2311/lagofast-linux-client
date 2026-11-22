package tunnel

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// DefaultSubnetsFile is read by liblagofast_bind.so on process startup so
// LD_PRELOAD game sockets know the active game's dynamic CIDRs.
const DefaultSubnetsFile = "/run/lagofast/subnets"

// DefaultGateway returns the default IPv4 gateway IP and outgoing interface.
func DefaultGateway() (gw, dev string, err error) {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return "", "", err
	}
	return parseDefaultGateway(string(out))
}

// parseDefaultGateway parses `ip route show default` line by line so a
// gateway-less default route (e.g. `default dev wt0`) never gets its dev paired
// with a gateway from a subsequent line.
func parseDefaultGateway(out string) (gw, dev string, err error) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		var lineGW, lineDev string
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "via" && lineGW == "" {
				lineGW = fields[i+1]
			}
			if fields[i] == "dev" && lineDev == "" {
				lineDev = fields[i+1]
			}
		}
		if lineGW != "" && lineDev != "" {
			return lineGW, lineDev, nil
		}
	}
	return "", "", fmt.Errorf("unable to determine default gateway")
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

// SetupTunRoutes installs on-link split-tunnel routes on tunDev for all valid
// cidrs that do not contain nodeIP. Returns the installed CIDRs and a cleanup function.
func SetupTunRoutes(tunDev, nodeIP string, cidrs []string) ([]string, func()) {
	nodeIPParsed := net.ParseIP(nodeIP)
	var valid []string
	seen := make(map[string]bool, len(cidrs))
	for _, cidr := range cidrs {
		if seen[cidr] {
			continue
		}
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if nodeIPParsed != nil && ipnet.Contains(nodeIPParsed) {
			continue
		}
		seen[cidr] = true
		valid = append(valid, cidr)
	}
	if len(valid) == 0 {
		return nil, func() {}
	}
	build := func(verb string) []string {
		lines := make([]string, 0, len(valid))
		for _, cidr := range valid {
			lines = append(lines, fmt.Sprintf("route %s %s dev %s metric 50", verb, cidr, tunDev))
		}
		return lines
	}
	runIPBatch(build("replace"))
	return valid, func() {
		runIPBatch(build("del"))
	}
}

// RouteBatch builds `ip -batch` lines (no leading "ip") for one route verb.
// Entries are validated here because iproute2 aborts the entire batch on a
// parse error (even with -force), so one malformed IP from the API would
// otherwise silently skip every bypass route after it.
func RouteBatch(verb string, cidrs []string, gw, dev string) []string {
	lines := make([]string, 0, len(cidrs))
	for _, cidr := range cidrs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			log.Printf("[LagoFast] Skipping invalid bypass route %q: %v", cidr, err)
			continue
		}
		lines = append(lines, fmt.Sprintf("route %s %s via %s dev %s", verb, cidr, gw, dev))
	}
	return lines
}

func runIPBatch(lines []string) {
	if len(lines) == 0 {
		return
	}
	cmd := exec.Command("ip", "-force", "-batch", "-")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Printf("[LagoFast] ip -batch reported errors (%v): %s", err, strings.TrimSpace(string(out)))
	}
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
