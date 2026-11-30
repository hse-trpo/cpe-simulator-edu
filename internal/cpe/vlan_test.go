package cpe

import (
	"strings"
	"testing"
)

func TestVLANRevisionProtectsBridgeDependencies(t *testing.T) {
	catalog, err := ReadCatalog(strings.NewReader(manifestVersion + "\n" + configuredID + "\tswitching\n"))
	if err != nil {
		t.Fatal(err)
	}
	blank, supported := catalog.VLAN(configuredID, VLANState{})
	if !supported || blank.Revision != 1 || len(blank.Ports) != 2 {
		t.Fatalf("unexpected baseline %+v", blank)
	}
	membership := VLANMembership{Bridge: labBridge, VLAN: 120, Tagged: []string{"lan1"}, Untagged: []string{"lan2"}}
	first, code := catalog.ApplyVLAN(configuredID, "success", VLANIntent{
		ExpectedRevision: 1, Action: "save_membership", Membership: &membership,
	}, VLANState{})
	if code != "applied" || first.L2Revision != 2 {
		t.Fatalf("membership result %q, revision %d", code, first.L2Revision)
	}
	membership.Tagged[0] = "control"
	if first.Memberships[0].Tagged[0] != "lan1" {
		t.Fatal("state was aliased to caller-owned ports")
	}

	row := VLANInterface{Name: "office", Parent: labBridge, VLAN: 120, MTU: 1500, Enabled: true}
	change := VLANIntent{ExpectedRevision: 1, Action: "save_interface", Interface: &row}
	if _, code = catalog.ApplyVLAN(configuredID, "success", change, first); code != "obsolete_configuration" {
		t.Fatal(code)
	}
	change.ExpectedRevision = 2
	next, code := catalog.ApplyVLAN(configuredID, "success", change, first)
	if code != "applied" || next.L2Revision != 3 {
		t.Fatalf("interface result %q, revision %d", code, next.L2Revision)
	}
	deletion := VLANIntent{ExpectedRevision: 3, Action: "delete_membership", Key: "bridge-local/120"}
	if _, code = catalog.ApplyVLAN(configuredID, "success", deletion, next); code != "vlan_in_use" {
		t.Fatal(code)
	}

	change.ExpectedRevision = 3
	change.Key = row.Name
	row.Parent = "control"
	if _, code = catalog.ApplyVLAN(configuredID, "success", change, next); code != "invalid_vlan_change" {
		t.Fatal(code)
	}
	if _, code = catalog.ApplyInterfaceMTU(configuredID, "success", InterfaceMTUChange{"lan1", 1, 1420}, InterfaceMTU{}); code != "device_unsupported" {
		t.Fatal("switching must use its single VLAN configuration domain")
	}
}
