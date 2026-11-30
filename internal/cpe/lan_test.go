package cpe

import (
	"strings"
	"testing"
	"time"
)

func TestLocalDHCPLeasesAndPoolChanges(t *testing.T) {
	catalog := wiredCatalog(t)
	start := time.Unix(50, 0).UTC()
	config := localConfig()
	state, code := catalog.ApplyLAN(configuredID, "success", LANIntent{1, "save_lan", &config}, LANState{}, WANState{}, start)
	if code != "applied" || state.Revision != 2 {
		t.Fatalf("initial configuration was not applied: %s (%+v)", code, state)
	}
	initial, _ := catalog.LAN(configuredID, state, start)
	if initial.Config == nil || len(initial.Leases) != 0 {
		t.Fatalf("configuration produced a lease before the client event: %+v", initial)
	}
	activeAt := start.Add(localClientDelay)
	active, _ := catalog.LAN(configuredID, state, activeAt)
	if len(active.Leases) != 1 || !active.Leases[0].Active || active.Leases[0].Address != config.Pool.FirstAddress {
		t.Fatalf("the client did not receive a lease from the configured range: %+v", active.Leases)
	}
	_, code = catalog.ApplyLAN(configuredID, "success", LANIntent{2, "clear_lan", nil}, state, WANState{}, activeAt)
	if code != "lan_active_lease" {
		t.Fatalf("clearing a currently leased subnet returned %s", code)
	}
	config.Pool.Name = "Renamed"
	next, code := catalog.ApplyLAN(configuredID, "success", LANIntent{2, "save_lan", &config}, state, WANState{}, activeAt)
	if code != "applied" || next.ConfiguredAt != start || state.Config.Pool.Name == config.Pool.Name {
		t.Fatalf("renaming the pool did not preserve the detached lease schedule: %s (%+v)", code, next)
	}
	expiry := active.Leases[0].ExpiresAt
	expired, _ := catalog.LAN(configuredID, next, expiry)
	if len(expired.Leases) != 1 || expired.Leases[0].Active {
		t.Fatalf("expected the last inactive lease at its exact expiry: %+v", expired.Leases)
	}
	cleared, code := catalog.ApplyLAN(configuredID, "success", LANIntent{3, "clear_lan", nil}, next, WANState{}, expiry)
	if code != "applied" || cleared.Config != nil || cleared.Revision != 4 {
		t.Fatalf("clearing the expired network failed: %s (%+v)", code, cleared)
	}
}

func TestLANAndWANExcludeTheSameEffectiveNetworkInEitherOrder(t *testing.T) {
	catalog := wiredCatalog(t)
	start := time.Unix(50, 0).UTC()
	local := localConfig()
	localIntent := LANIntent{1, "save_lan", &local}
	channel := WANConfig{Name: "Upstream", Interface: "wan1", Mode: "dhcp", Distance: 1, Enabled: true}
	wanIntent := WANIntent{1, "save_channel", "", &channel}
	localState, code := catalog.ApplyLAN(configuredID, "success", localIntent, LANState{}, WANState{}, start)
	if code != "applied" {
		t.Fatalf("LAN without WAN: %s", code)
	}
	if _, code = catalog.ApplyWAN(configuredID, "success", wanIntent, WANState{}, localState, start); code != "lan_wan_conflict" {
		t.Fatalf("WAN must protect the configured LAN network: %s", code)
	}
	wanState, code := catalog.ApplyWAN(configuredID, "success", wanIntent, WANState{}, LANState{}, start)
	if code != "applied" {
		t.Fatalf("existing 059 WAN without LAN: %s", code)
	}
	if _, code = catalog.ApplyLAN(configuredID, "success", localIntent, LANState{}, wanState, start); code != "lan_wan_conflict" {
		t.Fatalf("LAN must protect prospective WAN addresses before acquisition: %s", code)
	}
	local.Pool.FirstAddress = "192.0.2.1"
	if _, code = catalog.ApplyLAN(configuredID, "success", localIntent, LANState{}, WANState{}, start); code != "invalid_lan_change" {
		t.Fatalf("gateway inside the pool must be refused: %s", code)
	}
}

func TestLocalAllocatorRejectsAReservedRangeBetweenUsableEndpoints(t *testing.T) {
	catalog := wiredCatalog(t)
	config := LANConfig{Interface: "lan-service", Address: "200.0.0.1/1", Pool: &LANPool{
		Name: "Broad", Network: "128.0.0.0/1", FirstAddress: "169.253.255.250", LastAddress: "169.255.0.10",
		Gateway: "200.0.0.1", LeaseMinutes: 1, Enabled: true,
	}}
	intent := LANIntent{1, "save_lan", &config}
	if _, code := catalog.ApplyLAN(configuredID, "success", intent, LANState{}, WANState{}, time.Now()); code != "invalid_lan_change" {
		t.Fatalf("pool spanning link-local addresses returned %s", code)
	}
	config.Address, config.Pool = "240.0.0.1/24", nil
	if _, code := catalog.ApplyLAN(configuredID, "success", intent, LANState{}, WANState{}, time.Now()); code != "invalid_lan_change" {
		t.Fatalf("reserved local IPv4 address returned %s", code)
	}
}

func localConfig() LANConfig {
	return LANConfig{Interface: "lan-service", Address: "192.0.2.1/24", Pool: &LANPool{
		Name: "Local", Network: "192.0.2.0/24", FirstAddress: "192.0.2.10", LastAddress: "192.0.2.20",
		Gateway: "192.0.2.1", LeaseMinutes: 1, Enabled: true,
	}}
}

func wiredCatalog(t *testing.T) Catalog {
	t.Helper()
	catalog, err := ReadCatalog(strings.NewReader(manifestVersion + "\n" + configuredID + "\twired\n"))
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}
