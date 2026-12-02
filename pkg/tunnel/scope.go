package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	// BypassSocketMark tags sockets dialed by LagoFast/QyProxy itself so netfilter
	// scope rules never steer relay or control traffic back into lagofast0.
	BypassSocketMark = 0x4c46

	// ScopeRouteMark tags packets from the game cgroup so the policy rule sends them to
	// ScopeRouteTable.
	ScopeRouteMark = 0x4c47

	// ScopeRouteTable is the policy-routing table holding game CIDRs in game-only capture mode.
	ScopeRouteTable = 0x4c47

	// ScopeRulePriority sits well before the main table (32766).
	ScopeRulePriority = 10000

	DefaultScopeNFTTable      = "lagofast_scope"
	DefaultScopeIPTablesChain = "LAGOFAST_SCOPE"
)

// ScopeBackend identifies which netfilter tool manages cgroup packet marking.
type ScopeBackend string

const (
	BackendNFT      ScopeBackend = "nft"
	BackendIPTables ScopeBackend = "iptables"
)

// CommandRunner executes netfilter commands with optional stdin for testability.
type CommandRunner interface {
	Run(ctx context.Context, stdin, name string, args ...string) error
}

type execCommandRunner struct{}

func (execCommandRunner) Run(ctx context.Context, stdin, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		trimmed := strings.TrimSpace(string(out))
		if trimmed != "" {
			return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, trimmed)
		}
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// DetectScopeBackend chooses nft when installed, falling back to iptables.
func DetectScopeBackend() (ScopeBackend, error) {
	if _, err := exec.LookPath("nft"); err == nil {
		return BackendNFT, nil
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		return BackendIPTables, nil
	}
	return "", errors.New("tunnel: neither nft nor iptables found for game traffic scoping")
}

// CgroupScope names a cgroup v2 directory relative to the cgroup2 mount (e.g. "lagofast.slice").
// The zero value means "no scoping": rules match every local process.
type CgroupScope struct {
	Path string
}

// Enabled reports whether the scope restricts matching to a cgroup.
func (s CgroupScope) Enabled() bool { return strings.Trim(s.Path, "/") != "" }

func (s CgroupScope) clean() string { return strings.Trim(filepath.Clean("/"+s.Path), "/") }

// Level is the cgroup's depth below the root, as nftables `socket cgroupv2 level` expects.
func (s CgroupScope) Level() int {
	if !s.Enabled() {
		return 0
	}
	return len(strings.Split(s.clean(), "/"))
}

// nftMatch returns the nft expression (with trailing space) matching sockets created in the
// scope, or "" when unscoped. Sockets keep the cgroup they were created in, so a process
// moved in later only has its new sockets matched.
func (s CgroupScope) nftMatch() string {
	if !s.Enabled() {
		return ""
	}
	return fmt.Sprintf("socket cgroupv2 level %d %q ", s.Level(), s.clean())
}

func (s CgroupScope) iptablesMatch() []string {
	if !s.Enabled() {
		return nil
	}
	return []string{"-m", "cgroup", "--path", s.clean()}
}

func uniqueSortedIPv4Strings(ips []net.IP) []string {
	seen := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		seen[ip4.String()] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func uniqueSortedCIDRStrings(cidrs []net.IPNet) []string {
	seen := make(map[string]struct{}, len(cidrs))
	outNets := make([]net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		ip4 := c.IP.To4()
		if ip4 == nil {
			continue
		}
		masked := net.IPNet{IP: ip4.Mask(c.Mask), Mask: c.Mask}
		key := masked.String()
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		outNets = append(outNets, masked)
	}
	sort.Slice(outNets, func(i, j int) bool {
		if cmp := bytes.Compare(outNets[i].IP, outNets[j].IP); cmp != 0 {
			return cmp < 0
		}
		onesI, _ := outNets[i].Mask.Size()
		onesJ, _ := outNets[j].Mask.Size()
		return onesI < onesJ
	})
	out := make([]string, len(outNets))
	for i, n := range outNets {
		out[i] = n.String()
	}
	return out
}

// ParseCIDRs converts string CIDRs to deduplicated IPv4 net.IPNet values.
func ParseCIDRs(cidrs []string) []net.IPNet {
	out := make([]net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		_, ipnet, err := net.ParseCIDR(strings.TrimSpace(raw))
		if err != nil || ipnet == nil || ipnet.IP.To4() == nil {
			continue
		}
		out = append(out, *ipnet)
	}
	return out
}

// BuildScopeMarkNFTScript renders a route-type OUTPUT chain that marks packets from scope's
// cgroup headed to cidrs with routeMark. Changing the mark in a route chain makes the kernel
// re-run the route lookup, which then hits the fwmark policy rule.
func BuildScopeMarkNFTScript(tableName string, bypassMark, routeMark int, bypassIPs []net.IP, cidrs []net.IPNet, scope CgroupScope) string {
	if strings.TrimSpace(tableName) == "" {
		tableName = DefaultScopeNFTTable
	}
	bypassStrs := uniqueSortedIPv4Strings(bypassIPs)
	cidrStrs := uniqueSortedCIDRStrings(cidrs)

	var b strings.Builder
	fmt.Fprintf(&b, "table ip %s\n", tableName)
	fmt.Fprintf(&b, "delete table ip %s\n", tableName)
	fmt.Fprintf(&b, "table ip %s {\n", tableName)
	b.WriteString("\tset bypass_ips {\n\t\ttype ipv4_addr\n")
	if len(bypassStrs) > 0 {
		fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(bypassStrs, ", "))
	}
	b.WriteString("\t}\n")
	b.WriteString("\tset game_cidrs {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n")
	if len(cidrStrs) > 0 {
		fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(cidrStrs, ", "))
	}
	b.WriteString("\t}\n")
	b.WriteString("\tchain output {\n")
	b.WriteString("\t\ttype route hook output priority mangle; policy accept;\n")
	fmt.Fprintf(&b, "\t\tmeta mark 0x%08x return\n", uint32(bypassMark))
	b.WriteString("\t\tip daddr 127.0.0.0/8 return\n")
	b.WriteString("\t\tip daddr @bypass_ips return\n")
	fmt.Fprintf(&b, "\t\t%sip daddr @game_cidrs meta mark set 0x%08x\n", scope.nftMatch(), uint32(routeMark))
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String()
}

// ScopeMarker installs the netfilter rules that steer one cgroup's game traffic into the
// policy-routing table, leaving every other process (Discord, browsers) on the main table.
type ScopeMarker struct {
	mu         sync.Mutex
	backend    ScopeBackend
	tableName  string
	chainName  string
	bypassMark int
	routeMark  int
	scope      CgroupScope
	runner     CommandRunner
	installed  bool
	bypassSeen map[string]struct{}
}

// NewScopeMarker constructs a ScopeMarker; an empty backend auto-detects nft or iptables.
func NewScopeMarker(backend ScopeBackend, scope CgroupScope, runner CommandRunner) (*ScopeMarker, error) {
	if !scope.Enabled() {
		return nil, errors.New("tunnel: scope marker requires a cgroup path")
	}
	if backend == "" {
		detected, err := DetectScopeBackend()
		if err != nil {
			return nil, err
		}
		backend = detected
	}
	if runner == nil {
		runner = execCommandRunner{}
	}
	return &ScopeMarker{
		backend:    backend,
		tableName:  DefaultScopeNFTTable,
		chainName:  DefaultScopeIPTablesChain,
		bypassMark: BypassSocketMark,
		routeMark:  ScopeRouteMark,
		scope:      scope,
		runner:     runner,
		bypassSeen: make(map[string]struct{}),
	}, nil
}

// Install loads the marking rules for cidrs, skipping bypassIPs.
func (m *ScopeMarker) Install(ctx context.Context, bypassIPs []net.IP, cidrs []net.IPNet) error {
	bypassStrs := uniqueSortedIPv4Strings(bypassIPs)

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.backend == BackendNFT {
		script := BuildScopeMarkNFTScript(m.tableName, m.bypassMark, m.routeMark, bypassIPs, cidrs, m.scope)
		if err := m.runner.Run(ctx, script, "nft", "-f", "-"); err != nil {
			return fmt.Errorf("tunnel: install nftables scope marks: %w", err)
		}
	} else if err := m.installIPTablesLocked(ctx, bypassStrs, uniqueSortedCIDRStrings(cidrs)); err != nil {
		return err
	}
	m.bypassSeen = make(map[string]struct{}, len(bypassStrs))
	for _, s := range bypassStrs {
		m.bypassSeen[s] = struct{}{}
	}
	m.installed = true
	return nil
}

func (m *ScopeMarker) installIPTablesLocked(ctx context.Context, bypassStrs, cidrStrs []string) error {
	if err := m.runner.Run(ctx, "", "iptables", "-t", "mangle", "-N", m.chainName); err != nil {
		if cerr := m.cleanupIPTablesLocked(ctx); cerr != nil {
			return fmt.Errorf("tunnel: create iptables chain %s: %w", m.chainName, err)
		}
		if rerr := m.runner.Run(ctx, "", "iptables", "-t", "mangle", "-N", m.chainName); rerr != nil {
			return fmt.Errorf("tunnel: create iptables chain %s: %w", m.chainName, rerr)
		}
	}
	bypassHex := fmt.Sprintf("0x%x", uint32(m.bypassMark))
	routeHex := fmt.Sprintf("0x%x", uint32(m.routeMark))
	rules := [][]string{
		{"-t", "mangle", "-A", m.chainName, "-m", "mark", "--mark", bypassHex, "-j", "RETURN"},
		{"-t", "mangle", "-A", m.chainName, "-d", "127.0.0.0/8", "-j", "RETURN"},
	}
	for _, ip := range bypassStrs {
		rules = append(rules, []string{"-t", "mangle", "-A", m.chainName, "-d", ip + "/32", "-j", "RETURN"})
	}
	for _, cidr := range cidrStrs {
		rule := []string{"-t", "mangle", "-A", m.chainName, "-d", cidr}
		rule = append(rule, m.scope.iptablesMatch()...)
		rules = append(rules, append(rule, "-j", "MARK", "--set-mark", routeHex))
	}
	rules = append(rules, []string{"-t", "mangle", "-A", "OUTPUT", "-j", m.chainName})
	for _, args := range rules {
		if err := m.runner.Run(ctx, "", "iptables", args...); err != nil {
			cerr := m.cleanupIPTablesLocked(ctx)
			return errors.Join(fmt.Errorf("tunnel: iptables %s: %w", strings.Join(args, " "), err), cerr)
		}
	}
	return nil
}

// AddBypassIP exempts ip (e.g. a relay learned dynamically) from marking.
func (m *ScopeMarker) AddBypassIP(ctx context.Context, ip net.IP) error {
	ip4 := ip.To4()
	if ip4 == nil {
		return fmt.Errorf("tunnel: bypass IP must be IPv4, got %v", ip)
	}
	key := ip4.String()

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.installed {
		return nil
	}
	if _, ok := m.bypassSeen[key]; ok {
		return nil
	}
	if m.backend == BackendNFT {
		if err := m.runner.Run(ctx, "", "nft", "add", "element", "ip", m.tableName, "bypass_ips", fmt.Sprintf("{ %s }", key)); err != nil {
			return fmt.Errorf("tunnel: add nft scope bypass %s: %w", key, err)
		}
	} else if err := m.runner.Run(ctx, "", "iptables", "-t", "mangle", "-I", m.chainName, "3", "-d", key+"/32", "-j", "RETURN"); err != nil {
		return fmt.Errorf("tunnel: add iptables scope bypass %s: %w", key, err)
	}
	m.bypassSeen[key] = struct{}{}
	return nil
}

// Cleanup removes the marking table or chain.
func (m *ScopeMarker) Cleanup(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.installed {
		return nil
	}
	m.installed = false
	m.bypassSeen = make(map[string]struct{})
	if m.backend == BackendNFT {
		if err := m.runner.Run(ctx, "", "nft", "delete", "table", "ip", m.tableName); err != nil {
			return fmt.Errorf("tunnel: cleanup nftables table %s: %w", m.tableName, err)
		}
		return nil
	}
	return m.cleanupIPTablesLocked(ctx)
}

func (m *ScopeMarker) cleanupIPTablesLocked(ctx context.Context) error {
	var errs []error
	for _, args := range [][]string{
		{"-t", "mangle", "-D", "OUTPUT", "-j", m.chainName},
		{"-t", "mangle", "-F", m.chainName},
		{"-t", "mangle", "-X", m.chainName},
	} {
		if err := m.runner.Run(ctx, "", "iptables", args...); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// SetLooseReversePathFilter sets net.ipv4.conf.<iface>.rp_filter=2. In game-only mode the main
// table routes game servers via the physical NIC, so strict mode (1) would drop replies QyProxy
// writes back into the TUN. The kernel uses max(all, iface), so 2 always wins.
func SetLooseReversePathFilter(iface string) error {
	if iface == "" || iface == "." || iface == ".." || strings.Contains(iface, "/") {
		return fmt.Errorf("tunnel: invalid interface name %q", iface)
	}
	p := filepath.Join("/proc/sys/net/ipv4/conf", iface, "rp_filter")
	if err := os.WriteFile(p, []byte(strconv.Itoa(2)+"\n"), 0o644); err != nil {
		return fmt.Errorf("tunnel: set loose rp_filter on %s: %w", iface, err)
	}
	return nil
}
