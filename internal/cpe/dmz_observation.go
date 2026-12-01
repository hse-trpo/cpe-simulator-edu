package cpe

import (
	"net/netip"
	"time"
)

// DMZWANProbe records source admission and the independent IPv4 Forward verdict.
type DMZWANProbe struct {
	Source        string `json:"source"`
	Result        string `json:"result"`
	FilterVerdict string `json:"filterVerdict"`
}

// DMZNodeObservation binds test results to an exact node and address.
type DMZNodeObservation struct {
	NodeID   int64         `json:"nodeId"`
	Address  string        `json:"address"`
	WAN      []DMZWANProbe `json:"wan"`
	LANToDMZ string        `json:"lanToDmz"`
	DMZToLAN string        `json:"dmzToLan"`
	DMZToWAN string        `json:"dmzToWan"`
}

// DMZObservation relates five fixed model attempts per node to both policy revisions.
type DMZObservation struct {
	Revision         int64                `json:"revision"`
	FirewallRevision int64                `json:"firewallRevision"`
	ObservedAt       time.Time            `json:"observedAt"`
	WANAvailable     bool                 `json:"wanAvailable"`
	Nodes            []DMZNodeObservation `json:"nodes"`
}

type dmzDirection uint8

const (
	wanToDMZ dmzDirection = iota
	lanToDMZ
	dmzToLAN
	dmzToWAN
)

// DMZObservation evaluates the declared zone directions with no packet I/O.
func (c Catalog) DMZObservation(id string, state DMZState, firewall FirewallState, at time.Time) (DMZObservation, bool) {
	mode := c.variant(id)
	if !supportsFiltering(mode) {
		return DMZObservation{}, false
	}
	view := DMZObservation{Revision: max(1, state.Revision), FirewallRevision: max(1, firewall.Revision),
		ObservedAt: at, WANAvailable: mode != filteringNoWAN, Nodes: make([]DMZNodeObservation, 0, len(state.Nodes))}
	filters := firewallMatchers(firewall.Rules)
	witnesses := []netip.Addr{netip.MustParseAddr("203.0.113.47"), netip.MustParseAddr("203.0.113.53")}
	for _, node := range state.Nodes {
		row := DMZNodeObservation{
			NodeID: node.ID, Address: node.Address, WAN: make([]DMZWANProbe, 0, len(witnesses)),
			LANToDMZ: evaluateDMZFlow(lanToDMZ, node, view.WANAvailable, netip.Addr{}, filters).Result,
			DMZToLAN: evaluateDMZFlow(dmzToLAN, node, view.WANAvailable, netip.Addr{}, filters).Result,
			DMZToWAN: evaluateDMZFlow(dmzToWAN, node, view.WANAvailable, netip.Addr{}, filters).Result,
		}
		for _, source := range witnesses {
			row.WAN = append(row.WAN, evaluateDMZFlow(wanToDMZ, node, view.WANAvailable, source, filters))
		}
		view.Nodes = append(view.Nodes, row)
	}
	return view, true
}

func evaluateDMZFlow(direction dmzDirection, node DMZNode, wanAvailable bool, source netip.Addr, filters []firewallMatcher) DMZWANProbe {
	// Zone isolation has precedence over broad operator rules in Forward.
	if direction != wanToDMZ {
		return DMZWANProbe{Result: "zone_isolated"}
	}
	row := DMZWANProbe{Source: source.String()}
	if !node.Enabled {
		row.Result = "node_disabled"
		return row
	}
	if !wanAvailable {
		row.Result = "wan_address_unavailable"
		return row
	}

	eligible := false
	for _, trusted := range node.Sources {
		if netip.MustParsePrefix(trusted).Contains(source) {
			eligible = true
			break
		}
	}
	if !eligible {
		row.Result = "source_denied"
		return row
	}

	policy := firewallPolicies()[firewallChainOrder("forward")]
	packet := modeledPacket{chain: "forward", source: source, destination: netip.MustParseAddr(node.Address)}
	row.FilterVerdict = filterPacket(policy, filters, packet).action
	row.Result = "filter_blocked"
	if row.FilterVerdict == "allow" {
		row.Result = "model_forwarded"
	}
	return row
}
