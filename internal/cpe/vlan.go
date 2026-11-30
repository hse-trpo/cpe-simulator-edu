package cpe

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// VLANChangeKind commands a single change in the device-owned VLAN revision.
const VLANChangeKind = "config.vlan"

const vlanMaxRows = 32
const maxSafeRevision = (1 << 53) - 1
const labBridge = "bridge-local"

var vlanName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9._-]{0,31}$`)

// VLANInterface is an observed logical 802.1Q interface.
type VLANInterface struct {
	Name    string `json:"name"`
	Parent  string `json:"parent"`
	VLAN    int    `json:"vlan"`
	MTU     int    `json:"mtu"`
	Enabled bool   `json:"enabled"`
	Comment string `json:"comment"`
}

// VLANMembership is a static egress rule for one bridge and VLAN.
type VLANMembership struct {
	Bridge   string   `json:"bridge"`
	VLAN     int      `json:"vlan"`
	Tagged   []string `json:"tagged"`
	Untagged []string `json:"untagged"`
}

func (m VLANMembership) key() string { return fmt.Sprintf("%s/%d", m.Bridge, m.VLAN) }

// VLANIntent changes one row, using an empty key to add a new row.
type VLANIntent struct {
	ExpectedRevision int64           `json:"expectedRevision"`
	Action           string          `json:"action"`
	Key              string          `json:"key"`
	Interface        *VLANInterface  `json:"interface"`
	Membership       *VLANMembership `json:"membership"`
}

// Clone detaches the nested change records for downstream readers.
func (v VLANIntent) Clone() VLANIntent {
	if v.Interface != nil {
		row := *v.Interface
		v.Interface = &row
	}
	if v.Membership != nil {
		row := *v.Membership
		row.Tagged = slices.Clone(row.Tagged)
		row.Untagged = slices.Clone(row.Untagged)
		v.Membership = &row
	}
	return v
}

// VLANState contains the static records committed in the device journal.
type VLANState struct {
	Revision    int64            `json:"revision"`
	Interfaces  []VLANInterface  `json:"interfaces"`
	Memberships []VLANMembership `json:"memberships"`
}

// VLANSnapshot binds VLAN records to the current authorized data topology.
type VLANSnapshot struct {
	VLANState
	Parents []VLANParent `json:"parents"`
	Ports   []VLANPort   `json:"ports"`
	Bridges []VLANBridge `json:"bridges"`
}

// VLANParent advertises a current editable parent and its MTU ceiling.
type VLANParent struct {
	ID     string `json:"id"`
	MaxMTU int    `json:"maxMtu"`
}

// VLANPort exposes actual ingress filtering on a named data-plane port.
type VLANPort struct {
	ID               string `json:"id"`
	IngressFiltering bool   `json:"ingressFiltering"`
}

// VLANBridge identifies a bridge and its complete member set.
type VLANBridge struct {
	ID    string   `json:"id"`
	Ports []string `json:"ports"`
}

// VLAN returns the configured data-plane fixture and detached VLAN records.
// The control path is deliberately absent from the editable topology.
func (c Catalog) VLAN(id string, state VLANState) (VLANSnapshot, bool) {
	if c.variant(id) != switching {
		return VLANSnapshot{}, false
	}
	state.Interfaces = append([]VLANInterface{}, state.Interfaces...)
	state.Memberships = append([]VLANMembership{}, state.Memberships...)
	if state.Revision == 0 {
		state.Revision = 1
	}
	for i := range state.Memberships {
		state.Memberships[i].Tagged = slices.Clone(state.Memberships[i].Tagged)
		state.Memberships[i].Untagged = slices.Clone(state.Memberships[i].Untagged)
	}
	return VLANSnapshot{
		VLANState: state,
		Parents:   []VLANParent{{"lan1", 1500}, {"lan2", 1500}, {labBridge, 1500}},
		Ports:     []VLANPort{{"lan1", true}, {"lan2", false}},
		Bridges:   []VLANBridge{{labBridge, []string{"lan1", "lan2"}}},
	}, true
}

// ApplyVLAN validates the current topology and applies one row in the same
// revision domain as its dependencies. The caller commits state and receipt.
func (c Catalog) ApplyVLAN(id, scenario string, intent VLANIntent, state VLANState) (VLANState, string) {
	snapshot, supported := c.VLAN(id, state)
	switch {
	case !supported:
		return state, "device_unsupported"
	case scenario == "refused":
		return state, "actuator_refused"
	case intent.ExpectedRevision != snapshot.Revision:
		return state, "obsolete_configuration"
	case snapshot.Revision >= maxSafeRevision:
		return state, "invalid_vlan_change"
	}
	code := "invalid_vlan_change"
	switch intent.Action {
	case "save_interface", "delete_interface":
		if intent.Membership == nil {
			code = updateVLANInterfaces(&snapshot, intent)
		}
	case "save_membership", "delete_membership":
		if intent.Interface == nil {
			code = updateVLANMembership(&snapshot, intent)
		}
	}
	if code != "applied" {
		return state, code
	}
	snapshot.Revision++
	return snapshot.VLANState, code
}

func updateVLANInterfaces(snapshot *VLANSnapshot, change VLANIntent) string {
	rows := snapshot.Interfaces
	index := slices.IndexFunc(rows, func(row VLANInterface) bool { return row.Name == change.Key })
	if change.Key != "" && index < 0 {
		return "invalid_vlan_change"
	}
	if change.Action == "delete_interface" {
		if index < 0 || change.Interface != nil {
			return "invalid_vlan_change"
		}
		snapshot.Interfaces = slices.Delete(rows, index, 1+index)
		return "applied"
	}
	row := change.Interface
	if row == nil || !vlanName.MatchString(row.Name) || row.VLAN < 1 || row.VLAN > 4094 ||
		row.MTU < 576 || !utf8.ValidString(row.Comment) || strings.ContainsRune(row.Comment, 0) || utf8.RuneCountInString(row.Comment) > 240 {
		return "invalid_vlan_change"
	}
	parent := slices.IndexFunc(snapshot.Parents, func(parent VLANParent) bool { return parent.ID == row.Parent })
	if parent < 0 || row.MTU > snapshot.Parents[parent].MaxMTU ||
		slices.ContainsFunc(snapshot.Parents, func(parent VLANParent) bool { return parent.ID == row.Name }) {
		return "invalid_vlan_change"
	}
	for i, existing := range rows {
		if i != index && (existing.Name == row.Name || existing.Parent == row.Parent && existing.VLAN == row.VLAN) {
			return "invalid_vlan_change"
		}
	}
	if index < 0 {
		if len(rows) >= vlanMaxRows {
			return "invalid_vlan_change"
		}
		snapshot.Interfaces = append(rows, *row)
	} else if rows[index] == *row {
		return "vlan_unchanged"
	} else {
		rows[index] = *row
	}
	return "applied"
}

func updateVLANMembership(snapshot *VLANSnapshot, change VLANIntent) string {
	rows := snapshot.Memberships
	index := slices.IndexFunc(rows, func(row VLANMembership) bool { return row.key() == change.Key })
	if change.Key != "" && index < 0 {
		return "invalid_vlan_change"
	}
	if index >= 0 && (change.Membership == nil || change.Membership.key() != change.Key) &&
		slices.ContainsFunc(snapshot.Interfaces, func(row VLANInterface) bool {
			return row.Parent == rows[index].Bridge && row.VLAN == rows[index].VLAN
		}) {
		return "vlan_in_use"
	}
	if change.Action == "delete_membership" {
		if index < 0 || change.Membership != nil {
			return "invalid_vlan_change"
		}
		snapshot.Memberships = slices.Delete(rows, index, 1+index)
		return "applied"
	}
	row := change.Membership
	if row == nil || row.Bridge != labBridge || row.VLAN < 1 || row.VLAN > 4094 ||
		row.Tagged == nil || row.Untagged == nil || !slices.IsSorted(row.Tagged) || !slices.IsSorted(row.Untagged) {
		return "invalid_vlan_change"
	}
	allowed := snapshot.Bridges[0].Ports
	seen := map[string]bool{}
	for _, group := range [][]string{row.Tagged, row.Untagged} {
		for _, port := range group {
			if seen[port] || !slices.Contains(allowed, port) {
				return "invalid_vlan_change"
			}
			seen[port] = true
		}
	}
	if len(seen) == 0 {
		return "invalid_vlan_change"
	}
	for i, existing := range rows {
		if i != index && existing.key() == row.key() {
			return "invalid_vlan_change"
		}
	}
	next := VLANMembership{row.Bridge, row.VLAN, slices.Clone(row.Tagged), slices.Clone(row.Untagged)}
	if index < 0 {
		if len(rows) >= vlanMaxRows {
			return "invalid_vlan_change"
		}
		snapshot.Memberships = append(rows, next)
	} else if rows[index].key() == row.key() && slices.Equal(rows[index].Tagged, row.Tagged) && slices.Equal(rows[index].Untagged, row.Untagged) {
		return "vlan_unchanged"
	} else {
		rows[index] = next
	}
	return "applied"
}
