package api

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbeNodeUDPEchoSuccess(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	go func() {
		var buf [64]byte
		for {
			n, addr, err := pc.ReadFrom(buf[:])
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()

	udpAddr := pc.LocalAddr().(*net.UDPAddr)
	samples := probeNodeUDP(udpAddr.IP.String(), udpAddr.Port, 4, 2, 3, 2*time.Millisecond, 200*time.Millisecond)
	if len(samples) != 4 {
		t.Fatalf("got %d samples, want 4", len(samples))
	}
}

func TestProbeNodeUDPBailsOutEarly(t *testing.T) {
	// Bound UDP listener that never replies so probeNodeUDP times out cleanly without ICMP unreachable.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	udpAddr := pc.LocalAddr().(*net.UDPAddr)
	start := time.Now()
	samples := probeNodeUDP(udpAddr.IP.String(), udpAddr.Port, 6, 2, 3, 5*time.Millisecond, 60*time.Millisecond)
	elapsed := time.Since(start)

	if len(samples) != 0 {
		t.Fatalf("expected 0 samples, got %d", len(samples))
	}
	// 2 consecutive misses * 60ms = ~120ms, far shorter than 6 * 60ms = 360ms.
	if elapsed > 230*time.Millisecond {
		t.Fatalf("probeNodeUDP took %v; expected early bailout after 2 misses", elapsed)
	}
}

func TestMeasureHopDelaysWithGraceCancelsStragglers(t *testing.T) {
	orig := icmpProbeFn
	defer func() { icmpProbeFn = orig }()

	var cancelled atomic.Int32
	icmpProbeFn = func(ctx context.Context, ip string, count, maxMisses int, interval, timeout time.Duration) []float64 {
		switch ip {
		case "1.1.1.1":
			return []float64{12.4, 12.6}
		case "2.2.2.2":
			return []float64{18.2, 18.0}
		default:
			select {
			case <-ctx.Done():
				cancelled.Add(1)
				return nil
			case <-time.After(2 * time.Second):
				return []float64{900}
			}
		}
	}

	cands := []HopCandidate{
		{IP: "2.2.2.2"},
		{IP: "3.3.3.3"},
		{IP: "1.1.1.1"},
		{IP: "4.4.4.4"},
		{IP: "1.1.1.1"}, // duplicate should be ignored
	}

	start := time.Now()
	got := MeasureHopDelaysWithGrace(context.Background(), cands, 2, 2*time.Second, 8, 2, 40*time.Millisecond)
	elapsed := time.Since(start)

	if elapsed > 400*time.Millisecond {
		t.Fatalf("MeasureHopDelaysWithGrace took %v; stragglers were not cancelled", elapsed)
	}
	if cancelled.Load() != 2 {
		t.Fatalf("cancelled stragglers = %d, want 2", cancelled.Load())
	}
	if len(got) != 2 || got[0].IP != "1.1.1.1" || got[1].IP != "2.2.2.2" {
		t.Fatalf("unexpected sorted delays: %+v", got)
	}
}

func TestMeasureHopDelaysFallsBackToUDP(t *testing.T) {
	origICMP := icmpProbeFn
	origUDP := udpHopProbeFn
	defer func() {
		icmpProbeFn = origICMP
		udpHopProbeFn = origUDP
	}()

	icmpProbeFn = func(ctx context.Context, ip string, count, maxMisses int, interval, timeout time.Duration) []float64 {
		if ip == "1.1.1.1" {
			return []float64{25.0, 25.2, 25.1, 25.0, 24.9, 25.0}
		}
		return nil // 2.2.2.2 drops ICMP
	}

	var udpCalled atomic.Int32
	udpHopProbeFn = func(ctx context.Context, ip string, ports []int, count, maxMisses int, interval, timeout time.Duration) []float64 {
		if ip == "2.2.2.2" && len(ports) > 0 && ports[0] == 9993 {
			udpCalled.Add(1)
			return []float64{18.0, 18.1, 17.9, 18.0, 18.2, 18.0}
		}
		return nil
	}

	cands := []HopCandidate{
		{IP: "1.1.1.1"},
		{IP: "2.2.2.2", UdpingPort: []int{9993}},
	}

	gotGrace := MeasureHopDelaysWithGrace(context.Background(), cands, 2, 200*time.Millisecond, 4, 2, 50*time.Millisecond)
	if len(gotGrace) != 2 || gotGrace[0].IP != "2.2.2.2" || gotGrace[1].IP != "1.1.1.1" {
		t.Fatalf("MeasureHopDelaysWithGrace unexpected result: %+v", gotGrace)
	}

	gotStable := MeasureHopDelaysStable(cands, 2, 200*time.Millisecond, 4)
	if len(gotStable) != 2 || gotStable[0].IP != "2.2.2.2" || gotStable[1].IP != "1.1.1.1" {
		t.Fatalf("MeasureHopDelaysStable unexpected result: %+v", gotStable)
	}
	if udpCalled.Load() < 2 {
		t.Fatalf("expected UDP fallback in both stages, got %d calls", udpCalled.Load())
	}
}

func TestProbeHopUDPManyCtxEcho(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	go func() {
		var buf [64]byte
		for {
			n, addr, err := pc.ReadFrom(buf[:])
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()

	udpAddr := pc.LocalAddr().(*net.UDPAddr)
	samples := probeHopUDPManyCtx(context.Background(), udpAddr.IP.String(), []int{0, udpAddr.Port}, 3, 2, 2*time.Millisecond, 200*time.Millisecond)
	if len(samples) != 3 {
		t.Fatalf("got %d samples, want 3", len(samples))
	}
}
