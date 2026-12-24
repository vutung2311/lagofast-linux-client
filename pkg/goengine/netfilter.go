package goengine

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/lagofast/lagofast-vpn/pkg/tunnel"
)

const (
	DefaultNFTTable    = "lagofast_go"
	TProxyMark         = 0x4c48
	TProxyTable        = 0x4c48
	TProxyRulePriority = 10001
)

// RedirectConfig configures nftables TCP redirect and UDP TPROXY rules.
type RedirectConfig struct {
	TCPPort    int
	UDPPort    int
	BypassMark int
	CgroupPath string
	CIDRs      []string
	ExcludeIPs []string
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, stdin, name string, args ...string) error {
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

func cgroupMatchExpr(cgroupPath string) string {
	cleaned := strings.Trim(filepath.Clean("/"+cgroupPath), "/")
	if cleaned == "" || cleaned == "." {
		return ""
	}
	level := len(strings.Split(cleaned, "/"))
	return fmt.Sprintf("socket cgroupv2 level %d %q ", level, cleaned)
}

func cleanCIDRs(cidrs []string) []string {
	var out []string
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(c); err == nil {
			out = append(out, c)
		}
	}
	return out
}

func cleanExcludeIPs(ips []string) []string {
	var out []string
	for _, raw := range ips {
		raw = strings.TrimSpace(raw)
		if ip := net.ParseIP(raw); ip != nil && ip.To4() != nil {
			out = append(out, ip.String())
		}
	}
	return out
}

// BuildNFTRules generates an atomic nft -f - script installing TCP redirect
// and UDP TPROXY rules in table inet lagofast_go.
func BuildNFTRules(cfg RedirectConfig) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("add table inet %s\n", DefaultNFTTable))
	b.WriteString(fmt.Sprintf("flush table inet %s\n", DefaultNFTTable))
	b.WriteString(fmt.Sprintf("table inet %s {\n", DefaultNFTTable))

	cg := cgroupMatchExpr(cfg.CgroupPath)
	cidrs := cleanCIDRs(cfg.CIDRs)
	excludes := cleanExcludeIPs(cfg.ExcludeIPs)

	writeExclusions := func() {
		if cfg.BypassMark != 0 {
			b.WriteString(fmt.Sprintf("        meta mark 0x%x return\n", cfg.BypassMark))
		}
		b.WriteString("        ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return\n")
		if len(excludes) > 0 {
			b.WriteString(fmt.Sprintf("        ip daddr { %s } return\n", strings.Join(excludes, ", ")))
		}
	}

	b.WriteString("    chain output_tcp {\n")
	b.WriteString("        type nat hook output priority dstnat; policy accept;\n")
	writeExclusions()
	if len(cidrs) > 0 {
		b.WriteString(fmt.Sprintf("        %sip daddr { %s } ip protocol tcp redirect to :%d\n", cg, strings.Join(cidrs, ", "), cfg.TCPPort))
	} else {
		b.WriteString(fmt.Sprintf("        %sip protocol tcp redirect to :%d\n", cg, cfg.TCPPort))
	}
	b.WriteString("    }\n")

	// Reset pre-existing or leaked direct TCP sockets from the scoped cgroup/CIDRs
	// (e.g. opened before VPN connect or during a reconnect gap) so the game
	// reconnects through output_tcp -> goengine.
	if cg != "" || len(cidrs) > 0 {
		b.WriteString("    chain output_tcp_reset_leaked {\n")
		b.WriteString("        type filter hook output priority filter; policy accept;\n")
		writeExclusions()
		if len(cidrs) > 0 {
			b.WriteString(fmt.Sprintf("        %sip daddr { %s } ip protocol tcp ct status & dnat == 0 reject with tcp reset\n", cg, strings.Join(cidrs, ", ")))
		} else {
			b.WriteString(fmt.Sprintf("        %sip protocol tcp ct status & dnat == 0 reject with tcp reset\n", cg))
		}
		b.WriteString("    }\n")
	}

	b.WriteString("    chain output_udp {\n")
	b.WriteString("        type route hook output priority mangle; policy accept;\n")
	writeExclusions()
	if len(cidrs) > 0 {
		b.WriteString(fmt.Sprintf("        %sip daddr { %s } ip protocol udp meta mark set 0x%x\n", cg, strings.Join(cidrs, ", "), TProxyMark))
	} else {
		b.WriteString(fmt.Sprintf("        %sip protocol udp meta mark set 0x%x\n", cg, TProxyMark))
	}
	b.WriteString("    }\n")

	b.WriteString("    chain prerouting_udp {\n")
	b.WriteString("        type filter hook prerouting priority mangle; policy accept;\n")
	b.WriteString(fmt.Sprintf("        meta mark 0x%x ip protocol udp tproxy ip to 127.0.0.1:%d accept\n", TProxyMark, cfg.UDPPort))
	b.WriteString("    }\n")

	b.WriteString("}\n")
	return b.String()
}

// Redirector manages nftables + policy routing rules for the pure-Go engine.
type Redirector struct {
	Config RedirectConfig
	Runner tunnel.CommandRunner
}

func (r *Redirector) runner() tunnel.CommandRunner {
	if r.Runner != nil {
		return r.Runner
	}
	return execRunner{}
}

// Apply installs nftables rules and the local TPROXY policy route/rule.
func (r *Redirector) Apply(ctx context.Context) error {
	rules := BuildNFTRules(r.Config)
	if err := r.runner().Run(ctx, rules, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("goengine: apply nft rules: %w", err)
	}
	markStr := fmt.Sprintf("0x%x", TProxyMark)
	tableStr := strconv.Itoa(TProxyTable)
	prefStr := strconv.Itoa(TProxyRulePriority)
	_ = r.runner().Run(ctx, "", "ip", "rule", "del", "fwmark", markStr, "lookup", tableStr, "pref", prefStr)
	if err := r.runner().Run(ctx, "", "ip", "rule", "add", "fwmark", markStr, "lookup", tableStr, "pref", prefStr); err != nil {
		_ = r.Cleanup(ctx)
		return fmt.Errorf("goengine: add TPROXY ip rule: %w", err)
	}
	if err := r.runner().Run(ctx, "", "ip", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", tableStr); err != nil {
		_ = r.Cleanup(ctx)
		return fmt.Errorf("goengine: add TPROXY local route: %w", err)
	}
	return nil
}

// Cleanup removes nftables rules and the local TPROXY policy route/rule.
func (r *Redirector) Cleanup(ctx context.Context) error {
	markStr := fmt.Sprintf("0x%x", TProxyMark)
	tableStr := strconv.Itoa(TProxyTable)
	prefStr := strconv.Itoa(TProxyRulePriority)
	_ = r.runner().Run(ctx, "", "ip", "rule", "del", "fwmark", markStr, "lookup", tableStr, "pref", prefStr)
	_ = r.runner().Run(ctx, "", "ip", "route", "flush", "table", tableStr)
	_ = r.runner().Run(ctx, "", "nft", "delete", "table", "inet", DefaultNFTTable)
	return nil
}
