package qyproto

import "testing"

func TestKCPNoDelayInitialRTO(t *testing.T) {
	k := NewKCP(1, nil)
	k.NoDelay(1, 10, 2, 1)
	if k.fastResend != 2 {
		t.Fatalf("fastResend = %d, want 2", k.fastResend)
	}
	if k.rxRTO != 80 {
		t.Fatalf("initial rxRTO = %d, want 80", k.rxRTO)
	}

	// Must not overwrite a measured SRTT-derived RTO.
	k.rxSRTT = 140
	k.rxRTO = 165
	k.NoDelay(1, 10, 2, 1)
	if k.rxRTO != 165 {
		t.Fatalf("measured rxRTO overwritten: got %d, want 165", k.rxRTO)
	}
}

func TestKCPFlushNowSingleEmit(t *testing.T) {
	var emitted [][]byte
	k := NewKCP(42, func(pkt []byte) {
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		emitted = append(emitted, cp)
	})
	k.NoDelay(1, 10, 2, 1)
	if rc := k.Send([]byte("ping")); rc != 0 {
		t.Fatalf("Send failed: %d", rc)
	}
	k.FlushNow(1000)
	if len(emitted) != 1 {
		t.Fatalf("emitted %d packet(s), want 1", len(emitted))
	}
	// Calling Update within the same interval must not double-emit.
	k.Update(1005)
	if len(emitted) != 1 {
		t.Fatalf("Update within interval emitted %d packet(s), want 1", len(emitted))
	}
}
