package cpe

import (
	"net/netip"
	"slices"
	"time"
)

// NATChangeKind changes one rule in the synthetic IPv4 NAT table.
const NATChangeKind = "config.nat"

const (
	natWAN         = "wan1"
	natWANAddress  = "198.51.100.1"
	natWANSubnet   = "198.51.100.0/24"
	natLANSubnet   = "192.0.2.0/24"
	natLANRouter   = "192.0.2.1"
	natController  = "192.0.2.10"
	maxNATRules    = 64
	maxNATPriority = 9999
	maxNATRuleID   = 4294967295
	natDestination = "dstnat"
	natSource      = "srcnat"
	natMasquerade  = "masquerade"
)

// NATRuleConfig describes one ingress or egress translation on the declared WAN.
// An empty source means any IPv4. A zero port means address-only translation.
type NATRuleConfig struct {
	Name         string `json:"name"`
	Priority     int    `json:"priority"`
	Action       string `json:"action"`
	Interface    string `json:"interface"`
	Source       string `json:"source"`
	Destination  string `json:"destination"`
	Protocol     string `json:"protocol"`
	ExternalPort int    `json:"externalPort"`
	Target       string `json:"target"`
	TargetPort   int    `json:"targetPort"`
	Enabled      bool   `json:"enabled"`
}

// NATRule retains identity when rank, selector or translation changes.
type NATRule struct {
	ID int64 `json:"id"`
	NATRuleConfig
}

// NATIntent applies one change to the shared NAT and port-forwarding revision.
type NATIntent struct {
	ExpectedRevision int64          `json:"expectedRevision"`
	Action           string         `json:"action"`
	RuleID           int64          `json:"ruleId"`
	Rule             *NATRuleConfig `json:"rule"`
}

// Clone detaches the nested rule from a stored command receipt.
func (i NATIntent) Clone() NATIntent {
	if i.Rule != nil {
		rule := *i.Rule
		i.Rule = &rule
	}
	return i
}

// NATState persists the common configuration and its monotonically allocated IDs.
type NATState struct {
	Revision   int64     `json:"revision"`
	LastRuleID int64     `json:"lastRuleId"`
	Rules      []NATRule `json:"rules"`
}

// NATSnapshot reports confirmed settings and the Firewall revision at the same read.
type NATSnapshot struct {
	Revision         int64     `json:"revision"`
	FirewallRevision int64     `json:"firewallRevision"`
	ObservedAt       time.Time `json:"observedAt"`
	WANInterface     string    `json:"wanInterface"`
	WANSelector      string    `json:"wanSelector"`
	LANPrefix        string    `json:"lanPrefix"`
	Rules            []NATRule `json:"rules"`
}

// NAT reads the confirmed configuration and declared topology.
func (c Catalog) NAT(id string, state NATState, firewall FirewallState, at time.Time) (NATSnapshot, bool) {
	if !supportsFiltering(c.variant(id)) {
		return NATSnapshot{}, false
	}
	return NATSnapshot{
		Revision: max(1, state.Revision), FirewallRevision: max(1, firewall.Revision),
		ObservedAt: at, WANInterface: natWAN, WANSelector: natWANAddress, LANPrefix: natLANSubnet,
		Rules: append([]NATRule{}, state.Rules...),
	}, true
}

// Valid checks stored rule identities, selectors and order before serving a restored journal.
func (s NATState) Valid() bool {
	if s.Revision < 2 || s.Revision > maxSafeRevision || len(s.Rules) > maxNATRules ||
		s.LastRuleID < 1 || s.LastRuleID > maxNATRuleID {
		return false
	}
	ids := make(map[int64]bool, len(s.Rules))
	for i, row := range s.Rules {
		if row.ID <= 0 || row.ID > s.LastRuleID || ids[row.ID] || !validNATRule(row.NATRuleConfig) ||
			i > 0 && compareNATRank(s.Rules[i-1], row) >= 0 ||
			natRuleConflict(s.Rules[:i], -1, row.NATRuleConfig) != "" {
			return false
		}
		ids[row.ID] = true
	}
	return true
}

// ApplyNAT changes one row without modifying forwarding policy or accepting a stale revision.
func (c Catalog) ApplyNAT(id, scenario string, intent NATIntent, old NATState) (NATState, int64, string) {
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
	if revision >= maxSafeRevision || !validNATIntent(intent) {
		return old, 0, "invalid_nat_change"
	}
	index := slices.IndexFunc(old.Rules, func(row NATRule) bool { return row.ID == intent.RuleID })
	if intent.RuleID != 0 && index < 0 {
		return old, 0, "nat_rule_missing"
	}

	next := old
	next.Rules = slices.Clone(old.Rules)
	ruleID := intent.RuleID
	if intent.Action == "delete_rule" {
		next.Rules = slices.Delete(next.Rules, index, index+1)
	} else {
		config := *intent.Rule
		if code := natRuleConflict(old.Rules, index, config); code != "" {
			return old, 0, code
		}
		if index < 0 {
			if len(next.Rules) >= maxNATRules || next.LastRuleID >= maxNATRuleID {
				return old, 0, "nat_capacity"
			}
			next.LastRuleID++
			ruleID = next.LastRuleID
			next.Rules = append(next.Rules, NATRule{ruleID, config})
		} else {
			if next.Rules[index].NATRuleConfig == config {
				return old, 0, "nat_unchanged"
			}
			next.Rules[index].NATRuleConfig = config
		}
		slices.SortFunc(next.Rules, compareNATRank)
	}
	next.Revision = revision + 1
	return next, ruleID, "applied"
}

func validNATIntent(i NATIntent) bool {
	if i.RuleID < 0 || i.RuleID > maxNATRuleID {
		return false
	}
	switch i.Action {
	case "save_rule":
		return i.Rule != nil && validNATRule(*i.Rule)
	case "delete_rule":
		return i.RuleID != 0 && i.Rule == nil
	}
	return false
}

func validNATRule(rule NATRuleConfig) bool {
	if rule.Interface != natWAN || rule.Priority < 1 || rule.Priority > maxNATPriority ||
		!validConfigLabel(rule.Name, 64) || !validOptionalIPv4Prefix(rule.Source) {
		return false
	}

	if rule.Action == natDestination {
		if rule.Destination != natWANAddress || !natHost(rule.Target, natLANSubnet) ||
			rule.Target == natLANRouter || rule.Target == natController {
			return false
		}
		if rule.Protocol == "" {
			return rule.ExternalPort == 0 && rule.TargetPort == 0
		}
		return (rule.Protocol == "tcp" || rule.Protocol == "udp") &&
			rule.ExternalPort >= 1 && rule.ExternalPort <= 65535 && rule.TargetPort >= 1 && rule.TargetPort <= 65535
	}

	if rule.Destination != "" || rule.Protocol != "" || rule.ExternalPort != 0 || rule.TargetPort != 0 {
		return false
	}
	switch rule.Action {
	case natSource:
		return natHost(rule.Target, natWANSubnet)
	case natMasquerade:
		return rule.Target == ""
	}
	return false
}

func natHost(raw, subnet string) bool {
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.Is4() || ip.String() != raw || !netip.MustParsePrefix(subnet).Contains(ip) {
		return false
	}
	last := ip.As4()[3]
	return last != 0 && last != 255
}

func compareNATRank(a, b NATRule) int {
	inA, inB := a.Action == natDestination, b.Action == natDestination
	if inA != inB {
		if inA {
			return -1
		}
		return 1
	}
	return a.Priority - b.Priority
}

func natRuleConflict(rules []NATRule, skip int, candidate NATRuleConfig) string {
	for i, row := range rules {
		sameDirection := (row.Action == natDestination) == (candidate.Action == natDestination)
		if i == skip || !sameDirection {
			continue
		}
		if row.Priority == candidate.Priority {
			return "nat_priority_conflict"
		}
		sameSource := row.Source == candidate.Source || anyNATSource(row.Source) && anyNATSource(candidate.Source)
		if row.Enabled && candidate.Enabled && sameSource && row.Destination == candidate.Destination &&
			row.Protocol == candidate.Protocol && row.ExternalPort == candidate.ExternalPort {
			return "nat_selector_conflict"
		}
	}
	return ""
}

func anyNATSource(raw string) bool { return raw == "" || raw == "0.0.0.0/0" }
