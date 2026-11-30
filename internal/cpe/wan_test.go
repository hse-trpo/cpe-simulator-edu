package cpe

import (
	"strings"
	"testing"
	"time"
)

func TestWANLeaseLifecycleChangesRouteWithoutChangingRevision(t *testing.T) {
	catalog, err := ReadCatalog(strings.NewReader(manifestVersion + "\n" + configuredID + "\twired\n"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	dhcp := WANConfig{Name: "Основной", Interface: "wan1", Mode: "dhcp", Distance: 1, Enabled: true}
	fallback := WANConfig{Name: "Резерв", Interface: "wan2", Mode: "static", Distance: 5, Enabled: true,
		Address: "203.0.113.10/31", Gateway: "203.0.113.11"}
	next, code := catalog.ApplyWAN(configuredID, "success", WANIntent{1, "save_channel", "", &dhcp}, WANState{}, LANState{}, start)
	if code != "applied" {
		t.Fatal(code)
	}
	next, code = catalog.ApplyWAN(configuredID, "success", WANIntent{2, "save_channel", "", &fallback}, next, LANState{}, start)
	if code != "applied" {
		t.Fatal(code)
	}
	for _, test := range []struct {
		offset   time.Duration
		state    string
		wantDHCP bool
	}{
		{0, "acquiring", false},
		{leaseDelay, "leased", true},
		{leaseRenewal + 3*time.Second, "leased", true},
		{leaseRenewal + leaseDuration, "expired", false},
	} {
		snapshot, ok := catalog.WAN(configuredID, next, start.Add(test.offset))
		if !ok || snapshot.Revision != 3 || snapshot.Channels[0].AddressStatus != test.state ||
			snapshot.Channels[0].Selected != test.wantDHCP || snapshot.Channels[1].Selected == test.wantDHCP {
			t.Fatalf("wrong WAN snapshot after %v: %+v", test.offset, snapshot)
		}
	}
	fallback.Interface = "lan1"
	if _, code := catalog.ApplyWAN(configuredID, "success", WANIntent{3, "save_channel", fallback.Name, &fallback}, next, LANState{}, start); code != "invalid_wan_change" {
		t.Fatal("protected LAN target accepted: " + code)
	}
}
