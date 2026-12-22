package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/lagofast/lagofast-vpn/pkg/booster"
	"github.com/lagofast/lagofast-vpn/pkg/procscope"
	"github.com/lagofast/lagofast-vpn/pkg/tunnel"
)

func printTunStatus() {
	iface, err := net.InterfaceByName(tunnel.DefaultTunName)
	if err != nil || iface == nil {
		fmt.Println("TUN:          Stopped")
		return
	}
	fmt.Printf("TUN:          Active interface '%s' (MTU: %d)\n", iface.Name, iface.MTU)
	st, serr := booster.ReadLiveStatus("")
	if serr != nil || st == nil || !st.Active {
		return
	}
	fmt.Printf("Game ID:      %d (zone %d)\n", st.GameID, st.ZoneID)
	if st.MultiHopLinks > 0 {
		fmt.Printf("Multi-hop:    %d link(s) — %s\n", st.MultiHopLinks, st.MultiHopSummary)
	} else if st.NodeIP != "" {
		fmt.Printf("Relay:        %s (%s)\n", st.NodeName, st.NodeIP)
	}
	if st.TunnelDelayMs > 0 || st.LocalDelayMs > 0 {
		fmt.Printf("Latency:      tunnel %dms (%d%% loss), local %dms, jitter %.2fms\n",
			st.TunnelDelayMs, st.TunnelLossPct, st.LocalDelayMs, st.JitterMs)
	}
	if st.KCPMode != "" {
		fmt.Printf("KCP:          %s (%d pooled tunnels)\n", st.KCPMode, st.KCPTunnels)
	}
	if st.TCPSessions > 0 {
		fmt.Printf("TCP:          multipath %s (%d TCP + %d KCP/UDP)\n", st.TCPMultipath, st.TCPSessions, st.UDPSessions)
	} else if st.TCPMultipath != "" {
		fmt.Println("TCP:          single-link (nodelay)")
	}
	if st.CaptureMode != "" {
		fmt.Printf("Capture:      %s", st.CaptureMode)
		if st.CaptureGroup != "" {
			fmt.Printf(" (%s)", st.CaptureGroup)
		}
		fmt.Println()
	}
}

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ";") }

func (s *stringList) Set(v string) error {
	if v = strings.TrimSpace(v); v != "" {
		*s = append(*s, v)
	}
	return nil
}

func printCaptureBanner(info booster.TunnelInfo) {
	if info.TunIP == nil {
		return
	}
	if info.CaptureMode != booster.CaptureGame {
		fmt.Println("Capture:    all processes (anything sending to the game's route table)")
		return
	}
	fmt.Printf("Capture:    game processes only (cgroup %s)\n", info.CaptureGroup)
	if len(info.CaptureNames) > 0 {
		fmt.Printf("            names: %s\n", strings.Join(info.CaptureNames, ", "))
	}
	for _, p := range info.CapturePaths {
		fmt.Printf("            path:  %s\n", p)
	}
}

// runMatch is a read-only dry run: it lists running processes the capture matcher
// would move into the game cgroup, so executable names or --game-path can be checked without root.
func runMatch(args []string) {
	cmd := flag.NewFlagSet("match", flag.ExitOnError)
	gameID := cmd.Int("g", 0, "Optional Game ID to include built-in presets (e.g. 54758)")
	var names, paths stringList
	cmd.Var(&names, "name", "Executable name to match (repeatable, e.g. wwm.exe)")
	cmd.Var(&paths, "game-path", "Game executable or launch script path (repeatable)")
	cmd.Parse(args)

	matcher := booster.ResolveCaptureMatcher(*gameID, names, paths)
	if matcher.Empty() {
		fmt.Println("Error: give -g <game_id> with a preset or at least one --name / --game-path.")
		os.Exit(2)
	}
	scoper := &procscope.Scoper{Matcher: matcher}
	procs, err := scoper.Matches()
	if err != nil {
		fmt.Printf("Error: scan processes: %v\n", err)
		os.Exit(1)
	}
	if len(procs) == 0 {
		fmt.Println("No running process matches.")
		return
	}
	fs := procscope.ProcFS{}
	for _, p := range procs {
		cg, _ := fs.Cgroup(p.PID)
		fmt.Printf("%7d  comm=%-15s  %s\n         exe=%s\n         cgroup=%s\n", p.PID, p.Comm, strings.Join(p.Argv, " "), p.Exe, cg)
	}
}
