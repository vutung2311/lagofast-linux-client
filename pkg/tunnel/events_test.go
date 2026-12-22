package tunnel

import "testing"

func TestParseDelayEvent(t *testing.T) {
	valid := EngineEvent{
		Code: 1,
		S2:   "ADDITIONAL_NODE_UPLOAD",
		S1:   `{"type":"network","eventName":"DELAY_DETECTION_CURRENT","errorCode":0,"data":{"local":{"delay":{"value":6},"pack_loss":{"value":0},"ip":"216.133.159.134"},"tunnel":{"delay":{"value":31},"pack_loss":{"value":2},"ip":"216.133.159.134"}}}`,
	}
	snap, ok := ParseDelayEvent(valid)
	if !ok {
		t.Fatal("expected valid delay event to parse")
	}
	if snap.LocalDelayMs != 6 || snap.LocalLossPct != 0 ||
		snap.TunnelDelayMs != 31 || snap.TunnelLossPct != 2 ||
		snap.RelayIP != "216.133.159.134" || snap.UpdatedAt.IsZero() {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// Non-matching event name or invalid JSON returns ok=false.
	if _, ok := ParseDelayEvent(EngineEvent{S2: "CONNECTED", S1: valid.S1}); ok {
		t.Fatal("expected non-ADDITIONAL_NODE_UPLOAD event ignored")
	}
	if _, ok := ParseDelayEvent(EngineEvent{S2: "ADDITIONAL_NODE_UPLOAD", S1: `{"eventName":"OTHER"}`}); ok {
		t.Fatal("expected non-DELAY_DETECTION_CURRENT event ignored")
	}
	if _, ok := ParseDelayEvent(EngineEvent{S2: "ADDITIONAL_NODE_UPLOAD", S1: `{not-json`}); ok {
		t.Fatal("expected malformed JSON ignored")
	}
}

func TestClassifyFatalEventAndAuth(t *testing.T) {
	for _, ev := range []EngineEvent{
		{S2: "AUTH_FAILED", S1: "bad token"},
		{S2: "FORCE_OFFLINE"},
	} {
		reason, fatal := ClassifyFatalEvent(ev)
		if !fatal || reason == "" {
			t.Fatalf("expected fatal for %+v", ev)
		}
		if !IsAuthFailureEvent(ev) {
			t.Fatalf("expected auth failure for %+v", ev)
		}
	}

	for _, ev := range []EngineEvent{
		{S2: "DISCONNECTED"},
		{S2: "CONNECTED_TIMEOUT"},
		{S2: "CONNECTING_TIMEOUT"},
	} {
		reason, fatal := ClassifyFatalEvent(ev)
		if !fatal || reason == "" {
			t.Fatalf("expected fatal for %+v", ev)
		}
		if IsAuthFailureEvent(ev) {
			t.Fatalf("did not expect auth failure for %+v", ev)
		}
	}

	for _, ev := range []EngineEvent{
		{S2: "CONNECTING"},
		{S2: "CONNECTED"},
		{S2: "ADDITIONAL_NODE_UPLOAD"},
	} {
		if _, fatal := ClassifyFatalEvent(ev); fatal {
			t.Fatalf("did not expect fatal for %+v", ev)
		}
	}
}
