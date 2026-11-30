package cpe

import "slices"

// BridgeChangeKind and BridgePortChangeKind identify distinct L2 operations.
const (
	BridgeChangeKind     = "config.bridge"
	BridgePortChangeKind = "config.bridge_port"
)

const maxBridges = 2

// BridgeSettings describes the configuration of one synthetic data-plane bridge.
type BridgeSettings struct {
	Name          string   `json:"name"`
	Members       []string `json:"members"`
	Protocol      string   `json:"protocol"`
	VLANFiltering bool     `json:"vlanFiltering"`
	Enabled       bool     `json:"enabled"`
}

// BridgePortChange changes one explicitly identified member's ingress policy.
type BridgePortChange struct {
	Bridge  string `json:"bridge"`
	Port    string `json:"port"`
	Enabled bool   `json:"enabled"`
}

// BridgeIntent carries one typed bridge or port operation under the L2 revision.
type BridgeIntent struct {
	ExpectedRevision int64             `json:"expectedRevision"`
	Action           string            `json:"action"`
	Key              string            `json:"key"`
	Bridge           *BridgeSettings   `json:"bridge"`
	Port             *BridgePortChange `json:"port"`
}

// Clone detaches the nested change records for downstream readers.
func (v BridgeIntent) Clone() BridgeIntent {
	if v.Bridge != nil {
		record := *v.Bridge
		record.Members = slices.Clone(record.Members)
		v.Bridge = &record
	}
	if v.Port != nil {
		port := *v.Port
		v.Port = &port
	}
	return v
}

// BridgeConfiguration extends the original VLAN journal. A nil configuration
// in a 057 journal uses the same fixed topology that 057 advertised.
type BridgeConfiguration struct {
	Bridges []BridgeSettings `json:"bridges"`
	Ingress map[string]bool  `json:"ingress"`
}

// BridgePort reports configured and effective policy from the same L2 revision.
type BridgePort struct {
	ID         string `json:"id"`
	Bridge     string `json:"bridge"`
	Configured bool   `json:"configured"`
	Effective  bool   `json:"effective"`
	Status     string `json:"status"`
}

// BridgeSnapshot combines the actual bridge configuration with VLAN dependencies.
type BridgeSnapshot struct {
	Revision        int64            `json:"revision"`
	Bridges         []BridgeSettings `json:"bridges"`
	Ports           []BridgePort     `json:"ports"`
	VLANInterfaces  []VLANInterface  `json:"vlanInterfaces"`
	VLANMemberships []VLANMembership `json:"vlanMemberships"`
}

func dataPorts() []string { return []string{"lan1", "lan2"} }

func currentBridges(state *BridgeConfiguration) BridgeConfiguration {
	if state == nil {
		return BridgeConfiguration{
			Bridges: []BridgeSettings{{Name: labBridge, Members: dataPorts(), Protocol: "rstp", VLANFiltering: true, Enabled: true}},
			Ingress: map[string]bool{"lan1": true, "lan2": false},
		}
	}
	bridges := append([]BridgeSettings{}, state.Bridges...)
	for i := range bridges {
		bridges[i].Members = slices.Clone(bridges[i].Members)
	}
	return BridgeConfiguration{
		Bridges: bridges,
		Ingress: map[string]bool{"lan1": state.Ingress["lan1"], "lan2": state.Ingress["lan2"]},
	}
}

// Bridge returns configuration and policy evaluated at one journal revision.
func (c Catalog) Bridge(id string, state VLANState) (BridgeSnapshot, bool) {
	vlan, supported := c.VLAN(id, state)
	if !supported {
		return BridgeSnapshot{}, false
	}
	configured := currentBridges(state.BridgeConfig)
	ports := make([]BridgePort, 0, len(configured.Ingress))
	for _, id := range dataPorts() {
		port := BridgePort{ID: id, Configured: configured.Ingress[id], Status: "unassigned"}
		for _, bridge := range configured.Bridges {
			if !slices.Contains(bridge.Members, id) {
				continue
			}
			port.Bridge = bridge.Name
			switch {
			case !bridge.Enabled:
				port.Status = "bridge_disabled"
			case !bridge.VLANFiltering:
				port.Status = "filtering_disabled"
			default:
				port.Status = "active"
				port.Effective = port.Configured
			}
			break
		}
		ports = append(ports, port)
	}
	return BridgeSnapshot{
		Revision: vlan.Revision, Bridges: configured.Bridges, Ports: ports,
		VLANInterfaces: vlan.Interfaces, VLANMemberships: vlan.Memberships,
	}, true
}

// ApplyBridge applies one bridge or named ingress operation under the same CAS
// as VLAN. An in-use parent or member cannot disappear as an implicit cascade.
func (c Catalog) ApplyBridge(id, kind, scenario string, intent BridgeIntent, state VLANState) (VLANState, string) {
	snapshot, supported := c.Bridge(id, state)
	switch {
	case !supported:
		return state, "device_unsupported"
	case scenario == "refused":
		return state, "actuator_refused"
	case intent.ExpectedRevision != snapshot.Revision:
		return state, "obsolete_configuration"
	case snapshot.Revision >= maxSafeRevision:
		return state, "invalid_bridge_change"
	}
	next := currentBridges(state.BridgeConfig)
	code := "invalid_bridge_change"
	switch {
	case kind == BridgePortChangeKind && intent.Action == "set_ingress" && intent.Bridge == nil && intent.Key == "":
		code = setIngress(&next, intent.Port)
	case kind == BridgeChangeKind && intent.Port == nil:
		code = changeBridge(&next, snapshot, intent)
	}
	if code != "applied" {
		return state, code
	}
	state.L2Revision = snapshot.Revision + 1
	state.BridgeConfig = &next
	return state, code
}

func setIngress(next *BridgeConfiguration, change *BridgePortChange) string {
	if change == nil || !slices.ContainsFunc(next.Bridges, func(row BridgeSettings) bool {
		return row.Name == change.Bridge && slices.Contains(row.Members, change.Port)
	}) {
		return "invalid_bridge_change"
	}
	if next.Ingress[change.Port] == change.Enabled {
		return "bridge_unchanged"
	}
	next.Ingress[change.Port] = change.Enabled
	return "applied"
}

func changeBridge(config *BridgeConfiguration, scope BridgeSnapshot, change BridgeIntent) string {
	rows := config.Bridges
	index := slices.IndexFunc(rows, func(row BridgeSettings) bool { return row.Name == change.Key })
	if change.Key != "" && index < 0 {
		return "invalid_bridge_change"
	}
	if change.Action == "delete_bridge" && index >= 0 && change.Bridge == nil {
		if bridgeInUse(scope, rows[index], nil) {
			return "bridge_in_use"
		}
		config.Bridges = slices.Delete(rows, index, 1+index)
		return "applied"
	}
	row := change.Bridge
	if change.Action != "save_bridge" || row == nil || !vlanName.MatchString(row.Name) ||
		len(row.Members) == 0 || !slices.IsSorted(row.Members) || slices.Contains(dataPorts(), row.Name) ||
		(row.Protocol != "rstp" && row.Protocol != "stp" && row.Protocol != "none") ||
		slices.ContainsFunc(scope.VLANInterfaces, func(r VLANInterface) bool { return r.Name == row.Name }) {
		return "invalid_bridge_change"
	}
	for i, port := range row.Members {
		if !slices.Contains(dataPorts(), port) || i > 0 && row.Members[i-1] == port {
			return "invalid_bridge_change"
		}
	}
	for i, other := range rows {
		if i != index && (other.Name == row.Name ||
			slices.ContainsFunc(other.Members, func(port string) bool { return slices.Contains(row.Members, port) })) {
			return "invalid_bridge_change"
		}
	}
	// Moving a port's forwarding context can affect a direct VLAN parent.
	for _, port := range row.Members {
		if (index < 0 || !slices.Contains(rows[index].Members, port)) && parentUsed(scope, port) {
			return "bridge_in_use"
		}
	}
	next := *row
	next.Members = slices.Clone(row.Members)
	if index < 0 {
		if len(rows) >= maxBridges {
			return "invalid_bridge_change"
		}
		config.Bridges = append(rows, next)
		return "applied"
	}
	if bridgeInUse(scope, rows[index], &next) {
		return "bridge_in_use"
	}
	if old := rows[index]; old.Name == next.Name && old.Protocol == next.Protocol &&
		old.Enabled == next.Enabled && old.VLANFiltering == next.VLANFiltering && slices.Equal(old.Members, next.Members) {
		return "bridge_unchanged"
	}
	rows[index] = next
	return "applied"
}

func parentUsed(scope BridgeSnapshot, name string) bool {
	return slices.ContainsFunc(scope.VLANInterfaces, func(row VLANInterface) bool { return row.Parent == name })
}

func bridgeInUse(scope BridgeSnapshot, old BridgeSettings, next *BridgeSettings) bool {
	removed := next == nil || old.Name != next.Name || !next.Enabled
	if removed && parentUsed(scope, old.Name) {
		return true
	}
	for _, port := range old.Members {
		if (removed || !slices.Contains(next.Members, port)) && parentUsed(scope, port) {
			return true
		}
	}
	for _, row := range scope.VLANMemberships {
		if row.Bridge != old.Name {
			continue
		}
		if removed {
			return true
		}
		for _, group := range [][]string{row.Tagged, row.Untagged} {
			if slices.ContainsFunc(group, func(port string) bool { return !slices.Contains(next.Members, port) }) {
				return true
			}
		}
	}
	return false
}
