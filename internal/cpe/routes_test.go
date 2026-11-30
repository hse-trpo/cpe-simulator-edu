package cpe

import (
	"testing"
	"time"
)

func TestStaticPreferenceUsesAllDirectNetworksAndTheSamePrefix(t *testing.T) {
	catalog := wiredCatalog(t)
	start := time.Unix(120, 0).UTC()
	wan := WANState{Revision: 7, Channels: []WANChannel{
		{WANConfig{Name: "Primary", Interface: "wan1", Mode: "dhcp", Distance: 1, Enabled: true}, start},
		{WANConfig{Name: "Backup", Interface: "wan2", Mode: "static", Address: "203.0.113.10/31", Gateway: "203.0.113.11", Distance: 2, Enabled: true}, start},
	}}
	lan := LANState{Revision: 4, Config: &LANConfig{Interface: "lan-service", Address: "10.33.0.1/24"}}
	state := RouteState{Revision: 6, Routes: []RouteConfig{
		{"Primary destination", "198.51.100.0/24", "192.0.2.1", "main", 5, true},
		{"Backup destination", "198.51.100.0/24", "203.0.113.11", "main", 8, true},
		{"Connected wins", "10.33.0.0/24", "203.0.113.11", "main", 1, true},
		{"Host route", "10.33.0.12/32", "203.0.113.11", "main", 12, true},
		{"Own address", "198.51.100.42/32", "10.33.0.1", "main", 3, true},
		{"Broadcast", "198.51.100.43/32", "10.33.0.255", "main", 3, true},
	}}
	view, supported := catalog.Routes(configuredID, state, wan, lan, start.Add(leaseDelay))
	if !supported || view.Revision != state.Revision || view.WANDefault == nil || view.WANDefault.Interface != "wan1" || len(view.Connected) != 3 || view.RecheckAt == nil {
		t.Fatalf("missing coherent connected/default projection: %+v", view)
	}
	for i, want := range []struct{ status, egress string }{{"preferred", "wan1"}, {"standby", "wan2"},
		{"standby", "wan2"}, {"preferred", "wan2"}, {"unresolved", ""}, {"unresolved", ""}} {
		if row := view.Static[i]; row.Status != want.status || row.Egress != want.egress {
			t.Errorf("record %d: %+v, want %+v", i, row, want)
		}
	}
	view, _ = catalog.Routes(configuredID, state, wan, lan, start.Add(leaseRenewal+leaseDuration))
	if view.Revision != state.Revision || view.RecheckAt != nil || len(view.Connected) != 2 || view.WANDefault == nil ||
		view.WANDefault.Interface != "wan2" || view.Static[0].Status != "unresolved" || view.Static[1].Status != "preferred" {
		t.Fatalf("expiry changed configuration or left a stale preferred route: %+v", view)
	}
}

func TestStaticAdministrativeChangesRejectProtectedPrefixesAndEnabledTies(t *testing.T) {
	catalog := wiredCatalog(t)
	primary := RouteConfig{"Route", "198.51.100.0/24", "192.0.2.1", "main", 2, true}
	state, code := catalog.ApplyRoute(configuredID, "success", RouteIntent{1, "save_route", "", &primary}, RouteState{})
	if code != "applied" || state.Revision != 2 {
		t.Fatalf("valid configuration did not apply independently of link state: %+v %s", state, code)
	}
	for _, destination := range []string{"0.0.0.0/0", "198.51.100.1/24", "127.0.0.0/8", "169.254.0.0/16", "2001:db8::/32"} {
		candidate := primary
		candidate.Prefix = destination
		if _, code := catalog.ApplyRoute(configuredID, "success", RouteIntent{2, "save_route", "", &candidate}, state); code != "invalid_route_change" {
			t.Errorf("protected or noncanonical destination %s returned %s", destination, code)
		}
	}
	backup := primary
	backup.NextHop = "203.0.113.11"
	if _, code := catalog.ApplyRoute(configuredID, "success", RouteIntent{2, "save_route", "", &backup}, state); code != "route_conflict" {
		t.Fatalf("equal enabled distance must not imply unverified ECMP: %s", code)
	}
	backup.Enabled = false
	state, code = catalog.ApplyRoute(configuredID, "success", RouteIntent{2, "save_route", "", &backup}, state)
	if code != "applied" {
		t.Fatalf("preparing a disabled candidate failed: %s", code)
	}
	backup.Enabled = true
	if _, code := catalog.ApplyRoute(configuredID, "success", RouteIntent{3, "save_route", routeKey(backup), &backup}, state); code != "route_conflict" {
		t.Fatalf("enabling a conflicting candidate must repeat validation: %s", code)
	}
}
