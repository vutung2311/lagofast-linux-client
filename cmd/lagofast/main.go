package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/lagofast/lagofast-vpn/pkg/api"
	"github.com/lagofast/lagofast-vpn/pkg/auth"
	"github.com/lagofast/lagofast-vpn/pkg/booster"
	"github.com/lagofast/lagofast-vpn/pkg/model"
	"github.com/lagofast/lagofast-vpn/pkg/tunnel"
)

type kcpModeFlag tunnel.KCPMode

func (k *kcpModeFlag) String() string {
	if *k == "" {
		return string(tunnel.KCPModeAuto)
	}
	return string(*k)
}

func (k *kcpModeFlag) Set(v string) error {
	mode, err := tunnel.ParseKCPMode(v)
	if err != nil {
		return err
	}
	*k = kcpModeFlag(mode)
	return nil
}

func (k *kcpModeFlag) IsBoolFlag() bool { return true }

func printUsage() {
	fmt.Println("LagoFast VPN Client for Linux")
	fmt.Println("\nUsage:")
	fmt.Println("  lagofast login                              Sign in with Google in any browser (prints the URL too)")
	fmt.Println("  lagofast login --no-open                    Only print the sign-in URL, e.g. for another device")
	fmt.Println("  lagofast login --from-browser [--browser id] Fallback: import a session from browser cookies")
	fmt.Println("  lagofast login --list-browsers              Show detected browser profiles")
	fmt.Println("  lagofast login --token <token>              Authenticate with web session token")
	fmt.Println("  lagofast login -u <account> -p <password>   Authenticate with account & password")
	fmt.Println("  lagofast games [-q <search>]                List supported games")
	fmt.Println("  lagofast nodes -g <game_id>                 List acceleration nodes for a game")
	fmt.Println("  lagofast connect -g <game_id> [-n <node>]   Start game acceleration tunnel")
	fmt.Println("  lagofast match [--name exe] [--game-path p] Dry-run check which running processes game-only capture matches")
	fmt.Println("  lagofast run <command> [args...]            Launch game process with traffic bound to lagofast0")
	fmt.Println("  lagofast status                             Display active session and TUN status")
	fmt.Println("  lagofast logout                             Clear saved credentials")
	fmt.Println("  lagofast nm-add [-g <game_id>] [-n <name>]  Add/update NetworkManager VPN profile")
	fmt.Println("  lagofast nm-install                         Install NetworkManager VPN plugin")
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		return
	}

	client := api.NewClient("")
	session, _ := model.LoadSession()
	if session != nil {
		client.SetToken(session.Token, session.UID)
		client.Account = session.Account
	}

	command := os.Args[1]
	switch command {
	case "login":
		loginCmd := flag.NewFlagSet("login", flag.ExitOnError)
		account := loginCmd.String("u", "", "Account username or email")
		password := loginCmd.String("p", "", "Account password")
		_ = loginCmd.Bool("google", false, "Sign in with Google in any browser (the default)")
		noOpen := loginCmd.Bool("no-open", false, "Only print the sign-in URL (e.g. to open it on another device)")
		timeout := loginCmd.Duration("timeout", 5*time.Minute, "How long to wait for the sign-in to complete")
		fromBrowser := loginCmd.Bool("from-browser", false, "Fallback: import a session from Chromium browser cookies")
		googleToken := loginCmd.String("google-token", "", "Authenticate directly with Google ID token")
		loginToken := loginCmd.String("token", "", "Authenticate with existing Login-Credential token")
		browserPref := loginCmd.String("browser", os.Getenv("LAGOFAST_BROWSER"),
			`With --from-browser: profile to read, e.g. "chrome:Default", "chrome" or an email (env LAGOFAST_BROWSER)`)
		listBrowsers := loginCmd.Bool("list-browsers", false, "List detected browser profiles and exit")
		loginCmd.Parse(os.Args[2:])

		if *listBrowsers {
			printBrowserProfiles()
			return
		}

		var sess *model.UserSession
		var err error
		usedProfile := ""

		// validate checks a cookie token against LagoFast and keeps the session on success.
		validate := func(token string) error {
			s, verr := client.LoginWithToken(token)
			if verr != nil {
				return verr
			}
			sess = s
			return nil
		}

		if *fromBrowser {
			profiles := auth.DiscoverProfiles()
			if *browserPref != "" {
				profiles = auth.MatchProfiles(profiles, *browserPref)
				if len(profiles) == 0 {
					fmt.Printf("No browser profile matches %q. Run 'lagofast login --list-browsers'.\n", *browserPref)
					os.Exit(1)
				}
			}
			fmt.Println("Reading LagoFast session from browser cookies...")
			type found struct {
				p   auth.BrowserProfile
				tok string
				at  time.Time
			}
			var cands []found
			for _, p := range profiles {
				cookies, cerr := p.ReadLagofastCookies(auth.LoginCookieName)
				if cerr != nil {
					fmt.Printf("  %s: %v\n", p.Label(), cerr)
					continue
				}
				for _, c := range cookies {
					if c.Value != "" {
						cands = append(cands, found{p, c.Value, c.Created})
						break
					}
				}
			}
			if len(cands) == 0 {
				fmt.Println("No LagoFast login cookie found in any browser profile. Try plain 'lagofast login'.")
				os.Exit(1)
			}
			sort.Slice(cands, func(i, j int) bool { return cands[i].at.After(cands[j].at) })
			for _, c := range cands {
				fmt.Printf("Validating session from %s...\n", c.p.Label())
				if err = validate(c.tok); err == nil {
					usedProfile = c.p.ID()
					sess.LoginMethod = "browser-cookie"
					break
				}
				fmt.Printf("  rejected: %v\n", err)
			}
		} else if *loginToken != "" {
			fmt.Println("Validating session token with LagoFast...")
			if sess, err = client.LoginWithToken(*loginToken); err == nil {
				sess.LoginMethod = "token"
			}
		} else if *googleToken != "" {
			fmt.Println("Authenticating with Google ID token...")
			if sess, err = client.LoginWithGoogle(*googleToken); err == nil {
				sess.LoginMethod = "google-jwt"
			}
		} else if *account != "" || *password != "" {
			if *account == "" || *password == "" {
				fmt.Println("Error: -u and -p must be given together.")
				return
			}
			fmt.Printf("Authenticating account %s with LagoFast...\n", *account)
			if sess, err = client.Login(*account, *password); err == nil {
				sess.LoginMethod = "password"
			}
		} else {
			// Default: device-style Google sign-in that works in any browser.
			sess, err = deviceGoogleLogin(client, *noOpen, *timeout)
		}

		if err != nil || sess == nil {
			fmt.Printf("Login failed: %v\n", err)
			os.Exit(1)
		}
		sess.BrowserProfile = usedProfile

		if err := model.SaveSession(sess); err != nil {
			fmt.Printf("Failed to save session: %v\n", err)
			return
		}
		fmt.Printf("Successfully logged in! (UID: %s, Account: %s)\n", sess.UID, sess.Account)

	case "games":
		gamesCmd := flag.NewFlagSet("games", flag.ExitOnError)
		searchQuery := gamesCmd.String("q", "", "Search query for game")
		gamesCmd.Parse(os.Args[2:])

		fmt.Printf("Fetching game catalog (query: %q)...\n", *searchQuery)
		games, err := client.GetGameList(*searchQuery)
		if err != nil {
			fmt.Printf("Failed to get game list: %v\n", err)
			return
		}

		fmt.Printf("\n%-10s %-30s %s\n", "GAME ID", "NAME", "PACKAGE")
		fmt.Println("----------------------------------------------------------------------")
		for _, g := range games {
			fmt.Printf("%-10d %-30s %s\n", g.GameID, g.GameName, g.Package)
		}
		fmt.Printf("\nTotal: %d games\n", len(games))

	case "nodes":
		nodesCmd := flag.NewFlagSet("nodes", flag.ExitOnError)
		gameID := nodesCmd.Int("g", 0, "Game ID")
		nodesCmd.Parse(os.Args[2:])

		if *gameID == 0 {
			fmt.Println("Error: -g <game_id> is required.")
			return
		}

		fmt.Printf("Querying relay nodes for Game ID %d...\n", *gameID)
		nodes, err := client.GetGameNodes(*gameID)
		if err != nil {
			fmt.Printf("Failed to retrieve nodes: %v\n", err)
			return
		}

		fmt.Printf("\n%-8s %-25s %-18s %-6s %s\n", "NODE ID", "NAME", "IP", "PORT", "COUNTRY")
		fmt.Println("----------------------------------------------------------------------")
		for _, n := range nodes {
			fmt.Printf("%-8d %-25s %-18s %-6d %s\n", n.NodeID, n.NodeName, n.NodeIP, n.Port, n.Country)
		}

	case "match":
		runMatch(os.Args[2:])

	case "connect":
		connCmd := flag.NewFlagSet("connect", flag.ExitOnError)
		gameID := connCmd.Int("g", 0, "Game ID")
		zoneIDFlag := connCmd.Int("z", 0, "Zone ID (optional)")
		nodeIP := connCmd.String("n", "", "Optional custom node IP")
		tunName := connCmd.String("i", tunnel.DefaultTunName, "TUN interface name")
		mtu := connCmd.Int("mtu", tunnel.DefaultMTU, "TUN interface MTU")
		multiHop := connCmd.Bool("multihop", true, "Enable multi-hop links")
		multiHopLinks := connCmd.Int("multihop-links", 2, "Maximum multi-hop links (1 or 2)")
		kcpFlag := kcpModeFlag(tunnel.KCPModeAuto)
		connCmd.Var(&kcpFlag, "kcp", "KCP mode: auto, force (1x ARQ), dup2 (2x redundant), or off")
		kcpTunnels := connCmd.Int("kcp-tunnels", 0, "Number of pooled KCP tunnel connections (1-6, 0=auto/3)")
		tcpMultipathFlag := connCmd.String("tcp-multipath", "", "TCP multipath mode (hop_tcp_session): kcp (1 TCP + 1 KCP/UDP), dual (2 TCP + 1 KCP/UDP), tcp2 (2 TCP), or off (empty=auto)")
		captureFlag := connCmd.String("capture", "game", "Capture scope: game (only game processes) or all (all traffic to game CIDRs)")
		engineFlag := connCmd.String("engine", "native", "Data-plane engine: native (libproxy.so) or go (pure-Go transparent proxy)")
		var gameNames, gamePaths stringList
		connCmd.Var(&gameNames, "game-name", "Extra executable name to capture (repeatable, e.g. wwm.exe)")
		connCmd.Var(&gamePaths, "game-path", "Game executable or launch script to capture (repeatable)")
		connCmd.Parse(os.Args[2:])

		if *gameID == 0 {
			fmt.Println("Error: -g <game_id> is required.")
			return
		}
		if session == nil || session.Token == "" {
			fmt.Println("Error: No active login session found. Please run 'lagofast login' first.")
			return
		}
		if os.Geteuid() != 0 {
			fmt.Println("Error: 'lagofast connect' requires root privileges for ip -batch routes, nftables, and lagofast.slice.")
			fmt.Println("Use NetworkManager instead:")
			fmt.Println("  nmcli connection up 'LagoFast-WWM'")
			fmt.Println("Or run via pkexec:")
			fmt.Printf("  pkexec env HOME=%s /usr/local/bin/lagofast %s\n", os.Getenv("HOME"), strings.Join(os.Args[1:], " "))
			os.Exit(1)
		}
		engineMode := strings.ToLower(strings.TrimSpace(*engineFlag))
		if engineMode != "native" && engineMode != "go" {
			fmt.Printf("Error: -engine must be 'native' or 'go' (got %q)\n", *engineFlag)
			return
		}
		captureMode, err := booster.ParseCaptureMode(*captureFlag)
		if err != nil {
			fmt.Printf("Error: %v\n", err)
			return
		}
		if *kcpTunnels != 0 && (*kcpTunnels < tunnel.MinKCPTunnelCount || *kcpTunnels > tunnel.MaxKCPTunnelCount) {
			fmt.Printf("Error: -kcp-tunnels must be 0 or between %d and %d\n", tunnel.MinKCPTunnelCount, tunnel.MaxKCPTunnelCount)
			return
		}
		var tcpMultipath tunnel.TCPMultipathMode
		if strings.TrimSpace(*tcpMultipathFlag) != "" {
			parsed, terr := tunnel.ParseTCPMultipathMode(*tcpMultipathFlag)
			if terr != nil {
				fmt.Printf("Error: %v\n", terr)
				return
			}
			tcpMultipath = parsed
		}
		kcpMode := tunnel.KCPMode(kcpFlag)

		mhMaxLinks := *multiHopLinks
		if !*multiHop {
			mhMaxLinks = 0
		} else if mhMaxLinks <= 0 {
			mhMaxLinks = 2
		}

		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()

		fmt.Printf("Initializing LagoFast tunnel on %s for Game ID %d...\n", *tunName, *gameID)
		active, err := booster.Start(ctx, booster.Options{
			Client:           client,
			Session:          session,
			GameID:           *gameID,
			ZoneID:           *zoneIDFlag,
			NodeIP:           *nodeIP,
			TunName:          *tunName,
			MTU:              *mtu,
			MultiHopMaxLinks: mhMaxLinks,
			KCP:              kcpMode != tunnel.KCPModeOff,
			KCPMode:          kcpMode,
			KCPTunnels:       *kcpTunnels,
			TCPMultipath:     tcpMultipath,
			Capture:          captureMode,
			EngineMode:       engineMode,
			GameNames:        gameNames,
			GamePaths:        gamePaths,
			Logf:             func(format string, args ...any) { fmt.Printf(format, args...) },
		})
		if err != nil {
			if ctx.Err() != nil {
				fmt.Println("\nCancelled.")
				return
			}
			fmt.Printf("Failed to start LagoFast tunnel: %v\n", err)
			os.Exit(1)
		}
		defer active.Close()

		info := active.Info()
		if info.EngineMode == "go" {
			fmt.Printf("✓ Pure-Go transparent proxy active (Engine: go, Routes: %d)\n", info.RouteCount)
		} else {
			fmt.Printf("✓ QyProxy tunnel active on %s (IP: %s/%d, MTU: %d, Routes: %d)\n",
				info.TunName, info.TunIP, info.PrefixLen, info.MTU, info.RouteCount)
		}
		fmt.Printf("Relay:      %s (%s:%d)\n", info.NodeName, info.NodeIP, info.NodePort)
		if info.MultiHopSummary != "" {
			fmt.Printf("Multi-hop:  %s\n", info.MultiHopSummary)
		}
		if info.KCPMode == tunnel.KCPModeOff {
			fmt.Println("KCP:        off")
		} else {
			fmt.Printf("KCP:        %s (%d pooled tunnels)\n", info.KCPMode, info.KCPTunnels)
		}
		if info.TCPSessions > 0 {
			fmt.Printf("TCP:        multipath %s (%d TCP + %d KCP/UDP)\n", info.TCPMultipath, info.TCPSessions, info.UDPSessions)
		} else {
			fmt.Println("TCP:        single-link (nodelay)")
		}
		printCaptureBanner(info)
		fmt.Println("LagoFast GPN connected. Press Ctrl+C to terminate.")

		select {
		case <-ctx.Done():
			fmt.Println("\nStopping tunnel...")
		case derr := <-active.Done():
			if derr != nil {
				fmt.Printf("\nTunnel worker stopped: %v\n", derr)
			}
		}

	case "status":
		if session == nil {
			fmt.Println("No active session found. Please run 'lagofast login'.")
			printTunStatus()
			os.Exit(1)
		}
		// Ask the backend: the session file alone says nothing about whether
		// LagoFast still accepts the token. Every field printed below comes from
		// this live response; nothing is filled in from local guesses.
		live, verr := client.LoginWithToken(session.Token)
		if verr != nil {
			if api.IsUnauthorized(verr) {
				fmt.Printf("Session:      EXPIRED or revoked (account %s). Run 'lagofast login'.\n", session.Account)
				printTunStatus()
				os.Exit(1)
			}
			fmt.Printf("Session:      UNKNOWN - could not reach LagoFast (%v)\n", verr)
			fmt.Printf("Saved for:    %s (UID %s), not verified now\n", session.Account, session.UID)
			printTunStatus()
			os.Exit(2)
		}
		fmt.Println("Session:      valid (confirmed by LagoFast just now)")
		fmt.Printf("Logged in as: %s\n", live.Account)
		fmt.Printf("User UID:     %s\n", live.UID)
		if live.Email != "" && live.Email != live.Account {
			fmt.Printf("Email:        %s\n", live.Email)
		}
		if live.Nickname != "" {
			fmt.Printf("Nickname:     %s\n", live.Nickname)
		}
		if live.ExpireTime > 0 {
			fmt.Printf("Expires:      %s\n", time.Unix(live.ExpireTime, 0).Format(time.RFC3339))
		} else {
			fmt.Println("Expires:      not reported by LagoFast")
		}
		if live.IsVIP {
			fmt.Println("VIP:          yes")
		} else {
			fmt.Println("VIP:          not reported by LagoFast")
		}
		method := session.LoginMethod
		if method == "" {
			method = "unknown (saved before login methods were recorded)"
		}
		fmt.Printf("Signed in via: %s\n", method)
		if session.Verified && session.VerifiedAt > 0 {
			fmt.Printf("Backend-issued at: %s\n", time.Unix(session.VerifiedAt, 0).Format(time.RFC3339))
		}
		if live.UID != session.UID {
			fmt.Printf("Warning: saved UID %s differs from the server's %s; run 'lagofast login' again.\n", session.UID, live.UID)
		}
		printTunStatus()

	case "logout":
		os.Remove(model.GetConfigPath())
		fmt.Println("Logged out successfully.")

	case "nm-add":
		nmAddCmd := flag.NewFlagSet("nm-add", flag.ExitOnError)
		gameID := nmAddCmd.Int("g", 54758, "Game ID")
		zoneID := nmAddCmd.Int("z", 0, "Zone ID (optional)")
		nodeIP := nmAddCmd.String("node", "", "Optional explicit node IP")
		multiHop := nmAddCmd.String("multihop", "2", "Multi-hop setting: 2, 1, or off")
		kcpFlag := kcpModeFlag(tunnel.KCPModeAuto)
		nmAddCmd.Var(&kcpFlag, "kcp", "KCP mode: auto, force (1x ARQ), dup2 (2x redundant), or off")
		kcpTunnels := nmAddCmd.Int("kcp-tunnels", 0, "Number of pooled KCP tunnel connections (1-6, 0=auto/3)")
		tcpMultipathFlag := nmAddCmd.String("tcp-multipath", "", "TCP multipath mode (hop_tcp_session): kcp, dual, tcp2, or off (empty=auto)")
		captureFlag := nmAddCmd.String("capture", "game", "Capture scope: game (only game processes) or all")
		var gameNames, gamePaths stringList
		nmAddCmd.Var(&gameNames, "game-name", "Extra executable name to capture (repeatable)")
		nmAddCmd.Var(&gamePaths, "game-path", "Game executable or launch script to capture (repeatable)")
		conName := nmAddCmd.String("n", "", "Connection name (default: LagoFast-WWM)")
		nmAddCmd.Parse(os.Args[2:])

		if _, err := booster.ParseCaptureMode(*captureFlag); err != nil {
			fmt.Printf("Error: %v\n", err)
			return
		}
		if *kcpTunnels != 0 && (*kcpTunnels < tunnel.MinKCPTunnelCount || *kcpTunnels > tunnel.MaxKCPTunnelCount) {
			fmt.Printf("Error: -kcp-tunnels must be 0 or between %d and %d\n", tunnel.MinKCPTunnelCount, tunnel.MaxKCPTunnelCount)
			return
		}
		var tcpMultipath tunnel.TCPMultipathMode
		if strings.TrimSpace(*tcpMultipathFlag) != "" {
			parsed, terr := tunnel.ParseTCPMultipathMode(*tcpMultipathFlag)
			if terr != nil {
				fmt.Printf("Error: %v\n", terr)
				return
			}
			tcpMultipath = parsed
		}
		kcpMode := tunnel.KCPMode(kcpFlag)
		for _, v := range append(append([]string(nil), gameNames...), gamePaths...) {
			if strings.ContainsAny(v, ",;") {
				fmt.Printf("Error: %q contains ',' or ';', which NetworkManager vpn.data cannot carry.\n", v)
				return
			}
		}

		targetName := *conName
		if targetName == "" {
			if *gameID == 54758 {
				targetName = "LagoFast-WWM"
			} else {
				targetName = fmt.Sprintf("LagoFast-Game-%d", *gameID)
			}
		}

		fmt.Printf("Configuring NetworkManager connection '%s' (Game ID: %d)...\n", targetName, *gameID)
		vpnParts := []string{fmt.Sprintf("game_id=%d", *gameID)}
		if *zoneID > 0 {
			vpnParts = append(vpnParts, fmt.Sprintf("zone_id=%d", *zoneID))
		}
		if n := strings.TrimSpace(*nodeIP); n != "" {
			vpnParts = append(vpnParts, fmt.Sprintf("node_ip=%s", n))
		}
		if mh := strings.TrimSpace(*multiHop); mh != "" && mh != "2" {
			vpnParts = append(vpnParts, fmt.Sprintf("multihop=%s", mh))
		}
		if kcpMode != tunnel.KCPModeAuto {
			vpnParts = append(vpnParts, fmt.Sprintf("kcp=%s", kcpMode))
		}
		if *kcpTunnels > 0 {
			vpnParts = append(vpnParts, fmt.Sprintf("kcp_tunnels=%d", *kcpTunnels))
		}
		if tcpMultipath != "" {
			vpnParts = append(vpnParts, fmt.Sprintf("tcp_multipath=%s", tcpMultipath))
		}
		vpnParts = append(vpnParts, fmt.Sprintf("capture=%s", strings.ToLower(strings.TrimSpace(*captureFlag))))
		if len(gameNames) > 0 {
			vpnParts = append(vpnParts, fmt.Sprintf("game_names=%s", strings.Join(gameNames, ";")))
		}
		if len(gamePaths) > 0 {
			vpnParts = append(vpnParts, fmt.Sprintf("game_paths=%s", strings.Join(gamePaths, ";")))
		}
		vpnData := strings.Join(vpnParts, ", ")

		checkCmd := exec.Command("nmcli", "connection", "show", targetName)
		if err := checkCmd.Run(); err != nil {
			addCmd := exec.Command("nmcli", "connection", "add",
				"type", "vpn",
				"vpn-type", "lagofast",
				"con-name", targetName,
				"vpn.data", vpnData,
				"ipv4.never-default", "yes",
				"connection.autoconnect", "no",
			)
			if err := addCmd.Run(); err != nil {
				fmt.Printf("Failed to add connection: %v\n", err)
				return
			}
			fmt.Printf("✓ Successfully created connection '%s' in NetworkManager (dynamic runtime routing).\n", targetName)
		} else {
			modCmd := exec.Command("nmcli", "connection", "modify",
				targetName,
				"vpn.data", vpnData,
				"ipv4.never-default", "yes",
				"ipv4.routes", "",
				"connection.autoconnect", "no",
			)
			if err := modCmd.Run(); err != nil {
				fmt.Printf("Failed to update connection: %v\n", err)
				return
			}
			fmt.Printf("✓ Updated existing NetworkManager connection '%s' (cleared static routes).\n", targetName)
		}
		fmt.Printf("You can now connect and disconnect from your desktop system tray, or via CLI:\n  nmcli connection up %q\n  nmcli connection down %q\n", targetName, targetName)

	case "run":
		if len(os.Args) < 3 {
			fmt.Println("Usage: lagofast run <command> [args...]")
			fmt.Println("\nAccelerates a specific game process by routing all its network traffic through lagofast0.")
			fmt.Println("\nExamples:")
			fmt.Println("  lagofast run wine WhereWindsMeet.exe")
			fmt.Println("  lagofast run steam steam://rungameid/54758")
			fmt.Printf("  Steam Launch Options: lagofast run %s\n", "%command%")
			return
		}

		// Check if lagofast0 is active
		_, ifaceErr := net.InterfaceByName("lagofast0")
		if ifaceErr != nil {
			fmt.Println("[LagoFast] Notice: 'lagofast0' interface is not active yet.")
			fmt.Println("           Connect via NetworkManager tray or 'nmcli connection up LagoFast-WWM'.")
			fmt.Println("           Launching process anyway; traffic will route through booster when active.")
		}

		targetBin, lookErr := exec.LookPath(os.Args[2])
		if lookErr != nil {
			fmt.Printf("Command not found: %s\n", os.Args[2])
			return
		}

		bindLib := "/usr/local/lib/liblagofast_bind.so"
		_, statErr := os.Stat(bindLib)
		if statErr != nil {
			abs, absErr := filepath.Abs("./bin/liblagofast_bind.so")
			if absErr != nil {
				abs = "./bin/liblagofast_bind.so"
			}
			bindLib = abs
		}

		env := os.Environ()
		existingPreload := os.Getenv("LD_PRELOAD")
		if existingPreload != "" {
			env = append(env, fmt.Sprintf("LD_PRELOAD=%s:%s", bindLib, existingPreload))
		} else {
			env = append(env, fmt.Sprintf("LD_PRELOAD=%s", bindLib))
		}
		env = append(env, "LAGOFAST_DEVICE=lagofast0")

		args := os.Args[2:]
		fmt.Printf("[LagoFast] Launching game process with bound tunnel 'lagofast0': %s\n", strings.Join(args, " "))
		execErr := syscall.Exec(targetBin, args, env)
		if execErr != nil {
			fmt.Printf("Failed to execute %s: %v\n", targetBin, execErr)
		}

	case "probe-go":
		runProbeGo(client, session, os.Args[2:])

	case "nm-install":
		installNetworkManagerPlugin()

	default:
		fmt.Printf("Unknown command: %s\n", command)
		printUsage()
	}
}

func installNetworkManagerPlugin() {
	serviceFileContent := `[VPN Connection]
name=lagofast
service=org.freedesktop.NetworkManager.lagofast
program=/usr/local/bin/nm-lagofast-service
supports-multiple-connections=false
`
	dbusPolicyContent := `<!DOCTYPE busconfig PUBLIC
 "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <policy user="root">
    <allow own="org.freedesktop.NetworkManager.lagofast"/>
    <allow send_destination="org.freedesktop.NetworkManager.lagofast"/>
  </policy>
  <policy context="default">
    <deny own="org.freedesktop.NetworkManager.lagofast"/>
    <deny send_destination="org.freedesktop.NetworkManager.lagofast"/>
  </policy>
</busconfig>
`
	fmt.Println("NetworkManager Plugin configuration:")
	fmt.Printf("\n1. Save to /etc/NetworkManager/VPN/nm-lagofast-service.name:\n%s\n", serviceFileContent)
	fmt.Printf("2. Save to /etc/dbus-1/system.d/nm-lagofast-service.conf:\n%s\n", dbusPolicyContent)
	fmt.Println("Run 'scripts/install-nm-plugin.sh' with pkexec to install automatically.")
}

func printBrowserProfiles() {
	profiles := auth.DiscoverProfiles()
	if len(profiles) == 0 {
		fmt.Println("No Chromium-based browser profiles found.")
		return
	}
	for _, p := range profiles {
		state := ""
		if tok, err := p.ReadLoginCredential(); err != nil {
			state = "  [cookies unreadable: " + err.Error() + "]"
		} else if tok != "" {
			state = "  [has LagoFast login cookie]"
		}
		fmt.Printf("  %-22s %s%s\n", p.ID(), p.Label(), state)
	}
	fmt.Println("\nOnly used by 'lagofast login --from-browser --browser <id>'.")
}

// deviceGoogleLogin runs the browser-independent Google sign-in: open (and print) a
// LagoFast URL bound to a fresh random state, then poll the backend until that
// state carries a session. No cookies, keyring or local callback server involved.
func deviceGoogleLogin(client *api.Client, noOpen bool, timeout time.Duration) (*model.UserSession, error) {
	state, err := api.NewLoginState()
	if err != nil {
		return nil, err
	}
	loginURL := api.GoogleLoginURL("", state)

	fmt.Println("Sign in to LagoFast with Google by opening this URL in any browser, on any device:")
	fmt.Printf("\n  %s\n\n", loginURL)
	if !noOpen && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "") {
		if cmd := exec.Command("xdg-open", loginURL); cmd.Start() == nil {
			go func() { _ = cmd.Wait() }()
			fmt.Println("(Opened in your default browser.)")
		} else {
			fmt.Println("(Could not run xdg-open; open the URL yourself.)")
		}
	}
	fmt.Printf("Waiting up to %s for sign-in to complete. Press Ctrl+C to cancel.\n", timeout)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ctx, cancelTimeout := context.WithTimeout(ctx, timeout)
	defer cancelTimeout()

	sess, err := client.PollGoogleLogin(ctx, state, api.PollOptions{
		OnPending: func(polls int, transient error) {
			if transient != nil {
				fmt.Printf("  still waiting (network problem, retrying: %v)\n", transient)
			} else if polls%10 == 0 {
				fmt.Println("  still waiting for sign-in...")
			}
		},
	})
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return nil, fmt.Errorf("timed out after %s waiting for sign-in", timeout)
	case errors.Is(err, context.Canceled):
		return nil, errors.New("cancelled")
	}
	return sess, err
}
