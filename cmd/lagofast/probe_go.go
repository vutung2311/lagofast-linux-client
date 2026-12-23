package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lagofast/lagofast-vpn/pkg/api"
	"github.com/lagofast/lagofast-vpn/pkg/model"
	"github.com/lagofast/lagofast-vpn/pkg/qyproto"
)

func runProbeGo(client *api.Client, session *model.UserSession, args []string) {
	fs := flag.NewFlagSet("probe-go", flag.ExitOnError)
	gameID := fs.Int("g", 54758, "Game ID to probe")
	zoneID := fs.Int("z", 0, "Zone ID (optional; defaults to 45983 for game 54758)")
	_ = fs.Parse(args)

	if session == nil || session.Token == "" {
		fmt.Println("No saved LagoFast session found. Run 'lagofast login' first.")
		os.Exit(1)
	}
	zid := *zoneID
	if zid <= 0 && *gameID == 54758 {
		zid = 45983
	}

	acct, err := client.GetAcctDetailAll(*gameID, zid)
	if err != nil {
		fmt.Printf("GetAcctDetailAll failed: %v\n", err)
		os.Exit(1)
	}
	username := session.Account
	if acct.Auth.AccountName != "" {
		username = acct.Auth.AccountName
	}
	plainPwd, err := api.DecryptAcctPassword(session.UID, acct.Auth.AccountPwd)
	if err != nil {
		fmt.Printf("DecryptAcctPassword failed: %v\n", err)
		os.Exit(1)
	}

	plan, err := client.PlanMultiHopLinks(*gameID, zid, 1)
	if err != nil {
		fmt.Printf("PlanMultiHopLinks failed: %v\n", err)
		os.Exit(1)
	}
	chosen := plan.Chosen[0]
	var entryPort int
	for _, p := range chosen.Path {
		if p.IP == chosen.PublicIP && len(p.TCPPort) > 0 {
			entryPort = p.TCPPort[0]
			break
		}
	}
	if entryPort <= 0 {
		fmt.Printf("No TCP entry port found for %s\n", chosen.PublicIP)
		os.Exit(1)
	}
	entryAddr := net.JoinHostPort(chosen.PublicIP, strconv.Itoa(entryPort))

	zoneFlag := strings.TrimSpace(acct.SelectAcctFlag)
	if zoneFlag == "" {
		zoneFlag = "sg"
	}

	// Order hops identically to api.BuildMultiLink: entry hop first, then remaining hops.
	var ordered []api.HopPathEntry
	for _, p := range chosen.Path {
		if p.IP == chosen.PublicIP {
			ordered = append(ordered, p)
			break
		}
	}
	for _, p := range chosen.Path {
		if p.IP != chosen.PublicIP {
			ordered = append(ordered, p)
		}
	}

	hops := make([]qyproto.NodeInfo, 0, len(ordered))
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
			Protocol:       1, // HopControlSession::composeNodeList sets protocol=1 unconditionally
			Index:          uint32(i + 1), // composeNodeList starts index at 1
			BackupTCPPorts: bTCP,
			BackupUDPPorts: bUDP,
		})
	}

	req := &qyproto.Connect{
		Type:     1,
		Version:  "1",
		AuthType: 0,
		UserInfo: &qyproto.UserInfo{
			Username:        username,
			Password:        plainPwd,
			DevType:         "20",
			DevSN:           "c7a544b6-7917-488b-b892-06b297b1028b",
			ProductLine:     "lagofast-android",
			ClientVersion:   "2.2.0.0",
			ShuntIdentifier: zoneFlag,
			AreaID:          uint32(zid),
			GameID:          strconv.Itoa(*gameID),
			GameIdentifier:  zoneFlag,
			TunnelName:      "lagofast0",
			ClientMode:      "1",
		},
		ClientInfo: &qyproto.ClientInfo{
			Type:   0,
			NodeID: 0,
		},
		ConnectInfo: &qyproto.ConnectInfo{
			CleanStart:               false,
			ConnectExpiryInterval:    1800,
			ServiceAbility:           4,
			TCPMaxConnections:        256,
			UDPMaxConnections:        512,
			ICMPMaxConnections:       64,
			ConnectionIdleTimeoutTCP: 60,
			ConnectionIdleTimeoutUDP: 60,
		},
		NodeList: &qyproto.NodeList{HopInfo: hops},
	}

	for _, h := range hops {
		fmt.Printf("  hop[%d]: ip=%s port=%d proto=%d tcp=%d udp=%d\n",
			h.Index, h.IP, h.Port, h.Protocol, len(h.BackupTCPPorts), len(h.BackupUDPPorts))
	}
	if frame, ferr := qyproto.EncodeCPLFrame(qyproto.CPLMsgConnect, req.Marshal()); ferr == nil {
		fmt.Printf("  cpl frame: len=%d hdr=%x\n", len(frame), frame[:qyproto.CPLHeaderSize])
	}

	fmt.Printf("Probing pure-Go CPL control handshake -> %s (%d hops, %.1fms)...\n", entryAddr, len(chosen.Path), chosen.Delay)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cc, ack, err := qyproto.DialControlTLS(ctx, entryAddr, req)
	if err != nil {
		fmt.Printf("DialControl failed: %v\n", err)
		if ack != nil {
			fmt.Printf("  ack: type=%d node_id=%d connect_id=%q err=%v\n", ack.Type, ack.NodeID, ack.ConnectID, ack.ErrorMessage)
		}
		os.Exit(1)
	}
	defer cc.Disconnect()

	fmt.Printf("AUTH_SUCCESS (pure Go)!\n")
	fmt.Printf("  type:       %d\n", ack.Type)
	fmt.Printf("  node_id:    %d\n", ack.NodeID)
	fmt.Printf("  connect_id: %s\n", ack.ConnectID)
	if ack.ConfigInfo != nil {
		ci := ack.ConfigInfo
		fmt.Printf("  mtu:        %d\n", ci.MTU)
		fmt.Printf("  tcp_ports:  %v\n", ci.TCPDataPorts)
		fmt.Printf("  udp_ports:  %v\n", ci.UDPDataPorts)
		fmt.Printf("  hb_intvl:   %ds (max=%d)\n", ci.HeartbeatInterval, ci.HeartbeatMaxTimes)
		fmt.Printf("  data_token: present=%v (len=%d)\n", ci.DataToken != "", len(ci.DataToken))
		fmt.Printf("  auth_token: present=%v (len=%d)\n", ci.AuthToken != "", len(ci.AuthToken))
	}
	if err := cc.SendHeartbeat(); err != nil {
		fmt.Printf("Heartbeat warning: %v\n", err)
	} else {
		fmt.Println("  heartbeat:  sent OK")
	}

	if ack.ConfigInfo != nil && len(ack.ConfigInfo.TCPDataPorts) > 0 {
		dataPort := ack.ConfigInfo.TCPDataPorts[0]
		for _, p := range ack.ConfigInfo.TCPDataPorts {
			if int(p) != entryPort {
				dataPort = p
				break
			}
		}
		dataAddr := net.JoinHostPort(chosen.PublicIP, strconv.Itoa(int(dataPort)))
		dataOpt := &qyproto.DataOption{
			ConnectID: ack.ConnectID,
			Token:     ack.ConfigInfo.DataToken,
			SrcIP:     "10.0.0.2",
			SrcPort:   54321,
			DstIP:     "1.1.1.1",
			DstPort:   80,
			MTU:       ack.ConfigInfo.MTU,
			Area:      zoneFlag,
		}
		fmt.Printf("Probing pure-Go data handshake (TCP XOR7) -> %s (dst 1.1.1.1:80, area=%s)...\n", dataAddr, zoneFlag)
		dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
		dconn, dack, derr := qyproto.DialDataTCP(dctx, dataAddr, dataOpt)
		dcancel()
		if derr != nil {
			fmt.Printf("DialDataTCP failed: %v\n", derr)
			if dack != nil {
				fmt.Printf("  data_ack: err=%v opt=%+v\n", dack.Error, dack.Option)
			}
			fmt.Printf("Falling back to pure-Go TLS data handshake -> %s...\n", dataAddr)
			dctx2, dcancel2 := context.WithTimeout(context.Background(), 5*time.Second)
			dconn, dack, derr = qyproto.DialDataTLS(dctx2, dataAddr, dataOpt)
			dcancel2()
			if derr != nil {
				fmt.Printf("DialDataTLS failed: %v\n", derr)
				if dack != nil {
					fmt.Printf("  data_ack: err=%v opt=%+v\n", dack.Error, dack.Option)
				}
			}
		}
		if derr == nil && dconn != nil {
			defer dconn.Close()
			fmt.Printf("DATA_SUCCESS (pure Go)!\n")
			if dack != nil && dack.Option != nil {
				fmt.Printf("  data_ack: connect_id=%s dst=%s:%d mtu=%d\n",
					dack.Option.ConnectID, dack.Option.DstIP, dack.Option.DstPort, dack.Option.MTU)
			}
			_ = dconn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, werr := dconn.Write([]byte("HEAD / HTTP/1.0\r\nHost: 1.1.1.1\r\n\r\n")); werr != nil {
				fmt.Printf("  http probe write failed: %v\n", werr)
			} else {
				line, rerr := bufio.NewReader(dconn).ReadString('\n')
				if rerr != nil {
					fmt.Printf("  http probe read failed: %v\n", rerr)
				} else {
					fmt.Printf("  http probe reply: %s\n", strings.TrimSpace(line))
				}
			}
		}
	}

	if ack.ConfigInfo != nil && len(ack.ConfigInfo.UDPDataPorts) > 0 {
		udpAddr := net.JoinHostPort(chosen.PublicIP, strconv.Itoa(int(ack.ConfigInfo.UDPDataPorts[0])))
		fmt.Printf("Probing pure-Go UDP data handshake -> %s (DNS query to 1.1.1.1:53)...\n", udpAddr)
		uctx, ucancel := context.WithTimeout(context.Background(), 3*time.Second)
		usess, uack, uerr := qyproto.DialDataUDP(uctx, udpAddr, &qyproto.DataOption{
			ConnectID: ack.ConnectID,
			Token:     ack.ConfigInfo.DataToken,
			SrcIP:     "10.0.0.2",
			SrcPort:   54322,
			DstIP:     "1.1.1.1",
			DstPort:   53,
			MTU:       ack.ConfigInfo.MTU,
			Area:      zoneFlag,
		})
		ucancel()
		if uerr != nil {
			fmt.Printf("DialDataUDP failed: %v\n", uerr)
			if uack != nil {
				fmt.Printf("  udp_data_ack: err=%v opt=%+v\n", uack.Error, uack.Option)
			}
		} else {
			defer usess.Close()
			fmt.Printf("UDP_DATA_SUCCESS (pure Go)!\n")
			// Minimal DNS A-record query for one.one.one.one (id=0x1234).
			dnsQuery := []byte{
				0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				3, 'o', 'n', 'e', 3, 'o', 'n', 'e', 3, 'o', 'n', 'e', 3, 'o', 'n', 'e', 0,
				0x00, 0x01, 0x00, 0x01,
			}
			if serr := usess.Send(net.IPv4(1, 1, 1, 1), 53, dnsQuery); serr != nil {
				fmt.Printf("  dns probe send failed: %v\n", serr)
			} else {
				_ = usess.SetReadDeadline(time.Now().Add(2 * time.Second))
				rbuf := make([]byte, 1500)
				dip, dport, rpayload, rerr := usess.Recv(rbuf)
				if rerr != nil {
					fmt.Printf("  dns probe recv failed: %v\n", rerr)
				} else {
					fmt.Printf("  dns probe reply: from=%s:%d len=%d id=%02x%02x\n", dip, dport, len(rpayload), rpayload[0], rpayload[1])
				}
			}
		}

		fmt.Printf("Probing pure-Go KCP-over-UDP HTTP (26-byte ikcp) -> %s (area=%s)...\n", udpAddr, zoneFlag)
		probeKCPHTTP := func(label, dstIP string, dstPort uint32, tcpOverUDP bool) bool {
			kctx, kcancel := context.WithTimeout(context.Background(), 4*time.Second)
			kconn, kack, kerr := qyproto.DialDataKCP(kctx, udpAddr, &qyproto.DataOption{
				ConnectID:  ack.ConnectID,
				Token:      ack.ConfigInfo.DataToken,
				SrcIP:      "10.10.10.2",
				SrcPort:    45679,
				DstIP:      dstIP,
				DstPort:    dstPort,
				MTU:        ack.ConfigInfo.MTU,
				Area:       zoneFlag,
				TCPOverUDP: tcpOverUDP,
			})
			kcancel()
			if kerr != nil {
				fmt.Printf("  %s (%s:%d) dial failed: %v\n", label, dstIP, dstPort, kerr)
				if kack != nil {
					fmt.Printf("    ack: err=%v opt=%+v\n", kack.Error, kack.Option)
				}
				return false
			}
			defer kconn.Close()
			if kack != nil && kack.Option != nil {
				fmt.Printf("  %s ack: kcp=%v conv=%#x tcp_over_udp=%v kcp_fully=%v mtu=%d\n",
					label, kack.Option.KCP, kack.Option.KCPConv, kack.Option.TCPOverUDP, kack.Option.KCPFully, kack.Option.MTU)
			}
			_ = kconn.SetDeadline(time.Now().Add(4 * time.Second))
			req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", dstIP)
			if _, werr := kconn.Write([]byte(req)); werr != nil {
				fmt.Printf("  %s (%s:%d) write failed: %v\n", label, dstIP, dstPort, werr)
				return false
			}
			line, rerr := bufio.NewReader(kconn).ReadString('\n')
			if rerr != nil {
				fmt.Printf("  %s (%s:%d) read failed: %v\n", label, dstIP, dstPort, rerr)
				return false
			}
			fmt.Printf("  %s_SUCCESS (%s:%d): %s\n", label, dstIP, dstPort, strings.TrimSpace(line))
			return true
		}
		if !probeKCPHTTP("KCP_HTTP_WWM", "8.221.198.190", 80, false) {
			if !probeKCPHTTP("KCP_TCPOVERUDP_WWM", "8.221.198.190", 80, true) {
				if !probeKCPHTTP("KCP_HTTP_CF", "1.1.1.1", 80, false) {
					probeKCPHTTP("KCP_TCPOVERUDP_CF", "1.1.1.1", 80, true)
				}
			}
		}
	}
}
