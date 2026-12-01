package cpe

import (
	"testing"
	"time"
)

func TestVPNDistinguishesConfigurationFromConnection(t *testing.T) {
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	catalog := Catalog{devices: map[string]variant{configuredID: filtering}}
	slots := vpnSlots()
	p := VPNProfile{"Site one", "wireguard", slots[0].Endpoints[0], "10.232.0.0/24", 1420, true}
	state, code := catalog.ApplyVPN(configuredID, "success", VPNIntent{1, "save_profile", slots[0].ID, &p}, VPNState{}, clock)
	if code != "applied" || !state.Valid() {
		t.Fatalf("profile confirmation = %+v, %q", state, code)
	}
	snapshot, _ := catalog.VPNConfiguration(configuredID, state, clock)
	if conn := ObserveVPN(snapshot, state.History).Connections[0]; conn.State != "connecting" || conn.Bytes != nil {
		t.Fatalf("applied config was presented as a link: %+v", conn)
	}
	snapshot.ObservedAt = clock.Add(2 * time.Second)
	if conn := ObserveVPN(snapshot, nil).Connections[0]; conn.State != "established" || conn.Bytes == nil ||
		*conn.Bytes != (VPNByteCounts{}) || len(conn.Samples) != 0 {
		t.Fatalf("established instant must report zero but no complete second: %+v", conn)
	}
	clock = clock.Add(5 * time.Second)
	snapshot.ObservedAt = clock
	if conn := ObserveVPN(snapshot, nil).Connections[0]; *conn.Bytes != (VPNByteCounts{375000, 187500}) ||
		len(conn.Samples) != 3 || conn.Samples[2].VPNByteCounts != (VPNByteCounts{}) || !conn.Samples[2].EndedAt.Equal(clock) {
		t.Fatalf("counts at the third completed second: %+v", conn)
	}

	q := VPNProfile{"Site two", "wireguard", slots[1].Endpoints[1], "10.232.0.80/28", 1280, false}
	if _, code = catalog.ApplyVPN(configuredID, "success", VPNIntent{2, "save_profile", slots[1].ID, &q}, state, clock); code != "vpn_network_overlap" {
		t.Fatal(code)
	}
	q.Network, q.Enabled = "10.232.1.0/24", true
	state, code = catalog.ApplyVPN(configuredID, "success", VPNIntent{2, "save_profile", slots[1].ID, &q}, state, clock)
	if code != "applied" || state.Profiles[0].RunID != 2 || state.Profiles[1].RunID != 3 {
		t.Fatalf("independent slot identities: %+v %q", state, code)
	}
	snapshot, _ = catalog.VPNConfiguration(configuredID, state, clock.Add(4*time.Second))
	conn := ObserveVPN(snapshot, state.History).Connections[1]
	if conn.State != "peer_unavailable" || conn.Bytes != nil || len(conn.Samples) != 0 {
		t.Fatalf("unavailable peer reported traffic: %+v", conn)
	}
	p.Name = "Renamed"
	state, code = catalog.ApplyVPN(configuredID, "success", VPNIntent{3, "save_profile", slots[0].ID, &p}, state, clock)
	if code != "applied" || state.Profiles[0].RunID != 2 || len(state.History) != 0 {
		t.Fatalf("rename changed network run: %+v %q", state, code)
	}
	state, code = catalog.ApplyVPN(configuredID, "success", VPNIntent{4, "delete_profile", slots[0].ID, nil}, state, clock)
	if code != "applied" || !state.Valid() || len(state.History) != 1 || state.History[0].Reason != "deleted" ||
		state.History[0].State != "established" || state.History[0].Name != "Renamed" || state.History[0].RunID != 2 {
		t.Fatalf("removed run must remain distinguishable: %+v %q", state, code)
	}
	state, code = catalog.ApplyVPN(configuredID, "success", VPNIntent{5, "save_profile", slots[0].ID, &p}, state, clock)
	if code != "applied" || !state.Valid() || state.Profiles[0].RunID != 6 || state.Profiles[1].RunID != 3 {
		t.Fatalf("reused slot identity did not distinguish generation: %+v %q", state, code)
	}
}

func TestVPNHistoryRemainsBoundedAndUsesSafeInputs(t *testing.T) {
	catalog := Catalog{devices: map[string]variant{configuredID: filtering}}
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	slot := vpnSlots()[0]
	p := VPNProfile{"Site", "wireguard", slot.Endpoints[0], "10.232.20.16/28", 1420, false}
	state := VPNState{}
	for revision := int64(1); revision <= 25; revision++ {
		p.Enabled = !p.Enabled
		next, code := catalog.ApplyVPN(configuredID, "success", VPNIntent{revision, "save_profile", slot.ID, &p}, state, clock.Add(time.Duration(revision)*time.Second))
		if code != "applied" || !next.Valid() {
			t.Fatalf("revision %d: %+v %s", revision, next, code)
		}
		state = next
	}
	if len(state.History) != vpnHistoryLimit || state.History[0].RunID != 10 || state.History[15].RunID != 25 {
		t.Fatalf("retention bounds: %+v", state.History)
	}
	for _, invalid := range []VPNProfile{
		{"Site", "ipsec", p.Endpoint, p.Network, 1420, true},
		{"Site", "wireguard", vpnSlots()[1].Endpoints[0], p.Network, 1420, true},
		{"Site", "wireguard", p.Endpoint, "0.0.0.0/0", 1420, false},
		{"Site", "wireguard", p.Endpoint, "10.232.20.17/28", 1420, false},
		{"Site", "wireguard", p.Endpoint, p.Network, 1421, false},
	} {
		if (VPNIntent{26, "save_profile", slot.ID, &invalid}).Valid() {
			t.Fatalf("unsafe input: %+v", invalid)
		}
	}
	if _, code := catalog.ApplyVPN(configuredID, "success", VPNIntent{26, "delete_profile", slot.ID, nil}, state, clock); code != "vpn_clock_regressed" {
		t.Fatal(code)
	}
}

func TestVPNRejectsStoredHistoryOutsideTheReportedPhase(t *testing.T) {
	activation := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	run := VPNRun{vpnSlots()[0].ID, 2, activation, VPNProfile{
		"Site", "wireguard", vpnSlots()[0].Endpoints[0], "10.232.0.0/24", 1420, true,
	}}
	closed := activation.Add(4 * time.Second)
	s := VPNState{3, closed, []VPNRun{}, []VPNClosure{closeVPNRun(run, closed, "deleted")}}
	if !s.Valid() {
		t.Fatal("valid established history was refused")
	}
	at := s.History[0].ConnectedAt.In(time.FixedZone("one hour east", 3600))
	s.History[0].ConnectedAt = &at
	if s.Valid() {
		t.Fatal("persisted handshake with an arbitrary offset was accepted")
	}
	s.History[0].VPNStatus = VPNStatus{State: "connecting", Since: &activation}
	if s.Valid() {
		t.Fatal("expired persisted connecting phase was accepted")
	}
	s.History[0] = closeVPNRun(run, activation.Add(time.Second), "deleted")
	if !s.Valid() {
		t.Fatal("a run closed before establishment was refused")
	}
}
