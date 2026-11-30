package cpe

import (
	"slices"
	"strings"
	"testing"
)

func TestBridgePortPolicyPreservesVLANReferencesAndRejectsStaleRevision(t *testing.T) {
	catalog, err := ReadCatalog(strings.NewReader(manifestVersion + "\n" + configuredID + "\tswitching\n"))
	if err != nil {
		t.Fatal(err)
	}
	state := VLANState{L2Revision: 4, Interfaces: []VLANInterface{{Name: "office", Parent: labBridge, VLAN: 120, MTU: 1500}},
		Memberships: []VLANMembership{{Bridge: labBridge, VLAN: 120, Tagged: []string{"lan1"}, Untagged: []string{"lan2"}}}}
	before, ok := catalog.Bridge(configuredID, state)
	if !ok || before.Revision != 4 || !before.Ports[0].Effective {
		t.Fatalf("057 projection changed: %+v", before)
	}
	nextBridge := before.Bridges[0]
	nextBridge.Enabled = false
	change := BridgeIntent{ExpectedRevision: 4, Action: "save_bridge", Key: labBridge, Bridge: &nextBridge}
	if _, code := catalog.ApplyBridge(configuredID, BridgeChangeKind, "success", change, state); code != "bridge_in_use" {
		t.Fatal(code)
	}
	nextBridge.Enabled = true
	nextBridge.VLANFiltering = false
	next, code := catalog.ApplyBridge(configuredID, BridgeChangeKind, "success", change, state)
	if code != "applied" || next.L2Revision != 5 {
		t.Fatalf("%s revision %d", code, next.L2Revision)
	}
	observed, _ := catalog.Bridge(configuredID, next)
	if !observed.Ports[0].Configured || observed.Ports[0].Effective || observed.Ports[0].Status != "filtering_disabled" {
		t.Fatalf("incorrect observed policy: %+v", observed.Ports[0])
	}
	if !slices.Equal(state.Interfaces, next.Interfaces) || !slices.Equal(state.Memberships[0].Tagged, next.Memberships[0].Tagged) {
		t.Fatal("bridge mutation changed VLAN data")
	}
	stale := VLANIntent{ExpectedRevision: 4, Action: "delete_interface", Key: "office"}
	if _, code := catalog.ApplyVLAN(configuredID, "success", stale, next); code != "obsolete_configuration" {
		t.Fatal(code)
	}
}
