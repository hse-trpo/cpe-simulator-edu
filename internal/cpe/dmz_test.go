package cpe

import (
	"slices"
	"testing"
	"time"
)

func TestDMZAdmissionAndDurableNodeIdentity(t *testing.T) {
	const device = "fixture"
	catalog := Catalog{devices: map[string]variant{device: filtering}}
	node := DMZNodeConfig{Name: "Lab edge", Interface: dmzInterface, Address: "203.0.113.130", Sources: []string{}, Enabled: false}
	intent := DMZIntent{ExpectedRevision: 1, Action: "save_node", Node: &node}
	state, id, result := catalog.ApplyDMZ(device, "", intent, DMZState{})
	if result != "applied" || id != 1 || !state.Valid() {
		t.Fatalf("add = %+v id=%d result=%s", state, id, result)
	}
	for _, test := range []struct {
		name, result string
		mutate       func(*DMZNodeConfig)
	}{
		{"duplicate address of disabled node", "dmz_address_conflict", func(n *DMZNodeConfig) { n.Enabled = true }},
		{"unknown zone", "invalid_dmz_change", func(n *DMZNodeConfig) { n.Interface = "lan1" }},
		{"router", "invalid_dmz_change", func(n *DMZNodeConfig) { n.Address = dmzRouter }},
		{"network", "invalid_dmz_change", func(n *DMZNodeConfig) { n.Address = "203.0.113.128" }},
		{"broadcast", "invalid_dmz_change", func(n *DMZNodeConfig) { n.Address = dmzBroadcast }},
		{"outside zone", "invalid_dmz_change", func(n *DMZNodeConfig) { n.Address = "192.0.2.40" }},
		{"null list", "invalid_dmz_change", func(n *DMZNodeConfig) { n.Sources = nil }},
		{"all IPv4", "invalid_dmz_change", func(n *DMZNodeConfig) { n.Sources = []string{"0.0.0.0/0"} }},
		{"LAN", "invalid_dmz_change", func(n *DMZNodeConfig) { n.Sources = []string{"192.0.2.40/32"} }},
		{"same zone range", "invalid_dmz_change", func(n *DMZNodeConfig) { n.Sources = []string{"203.0.113.128/25"} }},
		{"protected WAN address", "invalid_dmz_change", func(n *DMZNodeConfig) { n.Sources = []string{"198.51.100.1/32"} }},
		{"range contains protected WAN address", "invalid_dmz_change", func(n *DMZNodeConfig) { n.Sources = []string{"198.51.100.0/25"} }},
		{"host bits", "invalid_dmz_change", func(n *DMZNodeConfig) { n.Sources = []string{"203.0.113.47/24"} }},
		{"overlap", "invalid_dmz_change", func(n *DMZNodeConfig) { n.Sources = []string{"203.0.113.0/25", "203.0.113.47/32"} }},
		{"duplicate source", "invalid_dmz_change", func(n *DMZNodeConfig) { n.Sources = []string{"203.0.113.47/32", "203.0.113.47/32"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := node
			test.mutate(&candidate)
			intent := DMZIntent{ExpectedRevision: 2, Action: "save_node", Node: &candidate}
			maybe, assigned, result := catalog.ApplyDMZ(device, "", intent, state)
			if result != test.result || assigned != 0 || maybe.Revision != state.Revision {
				t.Fatalf("candidate = %+v id=%d result=%s", maybe, assigned, result)
			}
		})
	}
	if _, _, code := catalog.ApplyDMZ(device, "", intent, state); code != "obsolete_configuration" {
		t.Fatalf("stale command = %s", code)
	}
	removed, id, result := catalog.ApplyDMZ(device, "", DMZIntent{ExpectedRevision: 2, Action: "delete_node", NodeID: 1}, state)
	if result != "applied" || id != 1 || len(removed.Nodes) != 0 {
		t.Fatalf("remove = %+v id=%d result=%s", removed, id, result)
	}
	intent.ExpectedRevision = 3
	recreated, id, result := catalog.ApplyDMZ(device, "", intent, removed)
	if result != "applied" || id != 2 || !recreated.Valid() {
		t.Fatalf("recreate = %+v id=%d result=%s", recreated, id, result)
	}
}

func TestDMZWANAdmissionAndForwardAreSeparateFromIsolation(t *testing.T) {
	catalog := Catalog{devices: map[string]variant{"online": filtering, "without address": filteringNoWAN}}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	config := DMZNodeConfig{Name: "Host", Address: "203.0.113.130", Interface: dmzInterface, Sources: []string{}, Enabled: true}
	state := DMZState{Revision: 2, LastNodeID: 1, Nodes: []DMZNode{{1, config}}}
	assertWAN := func(view DMZObservation, availability bool, got, also string) {
		t.Helper()
		row := view.Nodes[0]
		if view.WANAvailable != availability || row.WAN[0].Result != got || row.WAN[1].Result != also ||
			row.LANToDMZ != "zone_isolated" || row.DMZToLAN != "zone_isolated" || row.DMZToWAN != "zone_isolated" {
			t.Fatalf("unexpected model result: %+v", row)
		}
	}
	closed, supported := catalog.DMZObservation("online", state, FirewallState{}, now)
	if !supported || closed.Revision != 2 || closed.FirewallRevision != 1 || !closed.ObservedAt.Equal(now) {
		t.Fatalf("missing provenance: %+v", closed)
	}
	assertWAN(closed, true, "source_denied", "source_denied")
	state.Nodes[0].Sources = []string{"203.0.113.47/32"}
	eligible, _ := catalog.DMZObservation("online", state, FirewallState{}, now)
	assertWAN(eligible, true, "filter_blocked", "source_denied")
	firewall := FirewallState{Revision: 7, Rules: []FirewallRule{
		{1, FirewallRuleConfig{Chain: "forward", Action: "allow", Enabled: true}},
	}}
	allowed, _ := catalog.DMZObservation("online", state, firewall, now)
	assertWAN(allowed, true, "model_forwarded", "source_denied")
	if allowed.FirewallRevision != 7 || allowed.Nodes[0].WAN[0].FilterVerdict != "allow" {
		t.Fatalf("incorrect Forward provenance: %+v", allowed)
	}
	without, _ := catalog.DMZObservation("without address", state, firewall, now)
	assertWAN(without, false, "wan_address_unavailable", "wan_address_unavailable")
	view, _ := catalog.DMZ("online", state, firewall, now)
	view.Nodes[0].Sources[0] = "203.0.113.53/32"
	if !slices.Equal(state.Nodes[0].Sources, []string{"203.0.113.47/32"}) {
		t.Fatal("snapshot changed durable state")
	}
	state.Nodes[0].Enabled = false
	disabled, _ := catalog.DMZObservation("online", state, firewall, now)
	assertWAN(disabled, true, "node_disabled", "node_disabled")
}
