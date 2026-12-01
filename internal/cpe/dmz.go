package cpe

import (
	"net/netip"
	"slices"
	"time"
)

// DMZChangeKind changes one host record in the isolated model zone.
const DMZChangeKind = "config.dmz"

const (
	dmzInterface = "dmz1"
	dmzSubnet    = "203.0.113.128/25"
	dmzRouter    = "203.0.113.129"
	dmzBroadcast = "203.0.113.255"
	maxDMZNodes  = 16
	maxDMZID     = 4294967295
)

// DMZNodeConfig binds one host to the declared zone and its WAN source prefixes.
type DMZNodeConfig struct {
	Name      string   `json:"name"`
	Interface string   `json:"interface"`
	Address   string   `json:"address"`
	Sources   []string `json:"sources"`
	Enabled   bool     `json:"enabled"`
}

// DMZNode retains its device-owned identity across edits.
type DMZNode struct {
	ID int64 `json:"id"`
	DMZNodeConfig
}

// DMZIntent changes one node against the current zone revision.
type DMZIntent struct {
	ExpectedRevision int64          `json:"expectedRevision"`
	Action           string         `json:"action"`
	NodeID           int64          `json:"nodeId"`
	Node             *DMZNodeConfig `json:"node"`
}

// Clone detaches editable prefix slices from stored intents.
func (v DMZIntent) Clone() DMZIntent {
	if v.Node != nil {
		node := *v.Node
		node.Sources = slices.Clone(node.Sources)
		v.Node = &node
	}
	return v
}

// DMZState persists valid nodes in stable ID order.
type DMZState struct {
	Revision   int64     `json:"revision"`
	LastNodeID int64     `json:"lastNodeId"`
	Nodes      []DMZNode `json:"nodes"`
}

// DMZSnapshot contains confirmed configuration and the related Firewall revision.
type DMZSnapshot struct {
	Revision         int64     `json:"revision"`
	FirewallRevision int64     `json:"firewallRevision"`
	ObservedAt       time.Time `json:"observedAt"`
	Interface        string    `json:"interface"`
	Prefix           string    `json:"prefix"`
	Nodes            []DMZNode `json:"nodes"`
}

// DMZ reads confirmed nodes without sharing the journal's prefix slices.
func (c Catalog) DMZ(id string, state DMZState, firewall FirewallState, at time.Time) (DMZSnapshot, bool) {
	if !supportsFiltering(c.variant(id)) {
		return DMZSnapshot{}, false
	}
	nodes := append([]DMZNode{}, state.Nodes...)
	for i := range nodes {
		nodes[i].Sources = slices.Clone(nodes[i].Sources)
	}
	return DMZSnapshot{max(1, state.Revision), max(1, firewall.Revision), at, dmzInterface, dmzSubnet, nodes}, true
}

// Valid rejects out-of-order, duplicate or invalid nodes on journal recovery.
func (s DMZState) Valid() bool {
	if s.Revision < 2 || s.Revision > maxSafeRevision || len(s.Nodes) > maxDMZNodes ||
		s.LastNodeID < 1 || s.LastNodeID > maxDMZID {
		return false
	}
	addresses := make(map[string]bool, len(s.Nodes))
	var previous int64
	for _, node := range s.Nodes {
		if node.ID <= previous || node.ID > s.LastNodeID || addresses[node.Address] || !validDMZNode(node.DMZNodeConfig) {
			return false
		}
		addresses[node.Address], previous = true, node.ID
	}
	return true
}

// ApplyDMZ changes a node while leaving Firewall, NAT and management configuration intact.
func (c Catalog) ApplyDMZ(id, scenario string, intent DMZIntent, old DMZState) (DMZState, int64, string) {
	if !supportsFiltering(c.variant(id)) {
		return old, 0, "device_unsupported"
	}
	if scenario == "refused" {
		return old, 0, "actuator_refused"
	}
	revision := max(1, old.Revision)
	if revision != intent.ExpectedRevision {
		return old, 0, "obsolete_configuration"
	}
	if revision >= maxSafeRevision || !validDMZIntent(intent) {
		return old, 0, "invalid_dmz_change"
	}
	index := slices.IndexFunc(old.Nodes, func(node DMZNode) bool { return node.ID == intent.NodeID })
	if intent.NodeID != 0 && index < 0 {
		return old, 0, "dmz_node_missing"
	}

	next := old
	next.Nodes = slices.Clone(old.Nodes)
	idForReceipt := intent.NodeID
	if intent.Action == "delete_node" {
		next.Nodes = slices.Delete(next.Nodes, index, index+1)
	} else {
		config := *intent.Clone().Node
		for i, node := range old.Nodes {
			if i != index && node.Address == config.Address {
				return old, 0, "dmz_address_conflict"
			}
		}
		if index < 0 {
			if len(next.Nodes) >= maxDMZNodes || next.LastNodeID >= maxDMZID {
				return old, 0, "dmz_capacity"
			}
			next.LastNodeID++
			idForReceipt = next.LastNodeID
			next.Nodes = append(next.Nodes, DMZNode{idForReceipt, config})
		} else {
			if sameDMZNode(next.Nodes[index].DMZNodeConfig, config) {
				return old, 0, "dmz_unchanged"
			}
			next.Nodes[index].DMZNodeConfig = config
		}
	}
	next.Revision = revision + 1
	return next, idForReceipt, "applied"
}

func sameDMZNode(a, b DMZNodeConfig) bool {
	return a.Name == b.Name && a.Interface == b.Interface && a.Address == b.Address && a.Enabled == b.Enabled &&
		slices.Equal(a.Sources, b.Sources)
}

func validDMZIntent(intent DMZIntent) bool {
	if intent.NodeID < 0 || intent.NodeID > maxDMZID {
		return false
	}
	switch intent.Action {
	case "save_node":
		return intent.Node != nil && validDMZNode(*intent.Node)
	case "delete_node":
		return intent.NodeID > 0 && intent.Node == nil
	}
	return false
}

func validDMZAddress(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	prefix := netip.MustParsePrefix(dmzSubnet)
	return err == nil && ip.Is4() && ip.String() == raw && prefix.Contains(ip) &&
		ip != prefix.Addr() && raw != dmzRouter && raw != dmzBroadcast
}

func validDMZNode(node DMZNodeConfig) bool {
	if node.Interface != dmzInterface || !validConfigLabel(node.Name, 64) || !validDMZAddress(node.Address) ||
		node.Sources == nil || len(node.Sources) > 4 {
		return false
	}
	private := netip.MustParsePrefix(natLANSubnet)
	zone := netip.MustParsePrefix(dmzSubnet)
	protectedWAN := netip.MustParseAddr(natWANAddress)
	prefixes := make([]netip.Prefix, 0, len(node.Sources))
	for i, source := range node.Sources {
		prefix, err := netip.ParsePrefix(source)
		if err != nil || !prefix.Addr().Is4() || prefix.String() != source || prefix.Masked() != prefix ||
			prefix.Bits() == 0 || prefix.Overlaps(private) || prefix.Overlaps(zone) || prefix.Contains(protectedWAN) ||
			i > 0 && source <= node.Sources[i-1] {
			return false
		}
		for _, other := range prefixes {
			if prefix.Overlaps(other) {
				return false
			}
		}
		prefixes = append(prefixes, prefix)
	}
	return true
}
