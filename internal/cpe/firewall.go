package cpe

import (
	"net/netip"
	"slices"
	"time"
)

// FirewallChangeKind changes one operator rule in the synthetic IPv4 filter.
const FirewallChangeKind = "config.firewall"

const (
	maxFirewallRules    = 64
	maxFirewallPriority = 9999
	maxFirewallID       = 4294967295
)

// FirewallRuleConfig is one bounded stateless match and its terminal verdict.
type FirewallRuleConfig struct {
	Chain       string `json:"chain"`
	Priority    int    `json:"priority"`
	Name        string `json:"name"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Action      string `json:"action"`
	Enabled     bool   `json:"enabled"`
}

// FirewallRule keeps identity stable when rank or predicates change.
type FirewallRule struct {
	ID int64 `json:"id"`
	FirewallRuleConfig
}

// FirewallIntent creates, changes or removes one operator rule at the expected revision.
type FirewallIntent struct {
	ExpectedRevision int64               `json:"expectedRevision"`
	Action           string              `json:"action"`
	RuleID           int64               `json:"ruleId"`
	Rule             *FirewallRuleConfig `json:"rule"`
}

// Clone detaches the nested rule from a stored command receipt.
func (i FirewallIntent) Clone() FirewallIntent {
	if i.Rule != nil {
		rule := *i.Rule
		i.Rule = &rule
	}
	return i
}

// FirewallState persists a complete rule revision and the next observation anchor.
type FirewallState struct {
	Revision   int64          `json:"revision"`
	LastRuleID int64          `json:"lastRuleId"`
	AppliedAt  time.Time      `json:"appliedAt"`
	Rules      []FirewallRule `json:"rules"`
}

// FirewallPolicy describes the fixed guard and default verdict for one chain.
type FirewallPolicy struct {
	Chain           string `json:"chain"`
	ManagementGuard bool   `json:"managementGuard"`
	DefaultAction   string `json:"defaultAction"`
}

// FirewallSnapshot contains confirmed settings without traffic observations.
type FirewallSnapshot struct {
	Revision   int64            `json:"revision"`
	ObservedAt time.Time        `json:"observedAt"`
	Policies   []FirewallPolicy `json:"policies"`
	Rules      []FirewallRule   `json:"rules"`
}

func firewallPolicies() []FirewallPolicy {
	return []FirewallPolicy{{"input", true, "drop"}, {"forward", false, "drop"}, {"output", true, "allow"}}
}

// Firewall reads the fixed policies and detached operator rules.
func (c Catalog) Firewall(id string, state FirewallState, at time.Time) (FirewallSnapshot, bool) {
	if !supportsFiltering(c.variant(id)) {
		return FirewallSnapshot{}, false
	}
	return FirewallSnapshot{
		Revision: max(1, state.Revision), ObservedAt: at,
		Policies: firewallPolicies(), Rules: append([]FirewallRule{}, state.Rules...),
	}, true
}

// Valid checks persisted rule identities and ranks when restoring a non-default state.
func (s FirewallState) Valid() bool {
	if s.Revision < 2 || s.Revision > maxSafeRevision || s.AppliedAt.IsZero() || len(s.Rules) > maxFirewallRules ||
		s.LastRuleID < 1 || s.LastRuleID > maxFirewallID {
		return false
	}
	ids := make(map[int64]bool, len(s.Rules))
	for i, row := range s.Rules {
		if row.ID <= 0 || row.ID > s.LastRuleID || ids[row.ID] || !validFirewallRule(row.FirewallRuleConfig) ||
			i > 0 && compareFirewallRank(s.Rules[i-1], row) >= 0 {
			return false
		}
		ids[row.ID] = true
	}
	return true
}

// ApplyFirewall updates one rule while preserving both immutable management guards.
func (c Catalog) ApplyFirewall(id, scenario string, intent FirewallIntent, old FirewallState, at time.Time) (FirewallState, int64, string) {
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
	if revision >= maxSafeRevision || !validFirewallIntent(intent) {
		return old, 0, "invalid_firewall_change"
	}
	index := slices.IndexFunc(old.Rules, func(row FirewallRule) bool { return row.ID == intent.RuleID })
	if intent.RuleID != 0 && index < 0 {
		return old, 0, "firewall_rule_missing"
	}
	next := old
	next.Rules = slices.Clone(old.Rules)
	ruleID := intent.RuleID
	switch intent.Action {
	case "delete_rule":
		next.Rules = slices.Delete(next.Rules, index, index+1)
	case "save_rule":
		config := *intent.Rule
		for i, existing := range next.Rules {
			if i != index && existing.Chain == config.Chain && existing.Priority == config.Priority {
				return old, 0, "firewall_priority_conflict"
			}
		}
		if index < 0 {
			if len(next.Rules) == maxFirewallRules || next.LastRuleID == maxFirewallID {
				return old, 0, "firewall_capacity"
			}
			next.LastRuleID++
			ruleID = next.LastRuleID
			next.Rules = append(next.Rules, FirewallRule{ruleID, config})
		} else {
			if next.Rules[index].FirewallRuleConfig == config {
				return old, 0, "firewall_unchanged"
			}
			next.Rules[index].FirewallRuleConfig = config
		}
		slices.SortFunc(next.Rules, compareFirewallRank)
	}
	next.Revision, next.AppliedAt = revision+1, at
	return next, ruleID, "applied"
}

func validFirewallIntent(i FirewallIntent) bool {
	if i.RuleID < 0 || i.RuleID > maxFirewallID {
		return false
	}
	switch i.Action {
	case "save_rule":
		return i.Rule != nil && validFirewallRule(*i.Rule)
	case "delete_rule":
		return i.RuleID != 0 && i.Rule == nil
	}
	return false
}

func validFirewallRule(rule FirewallRuleConfig) bool {
	return firewallChainOrder(rule.Chain) >= 0 && rule.Priority > 0 && rule.Priority <= maxFirewallPriority &&
		validConfigLabel(rule.Name, 64) && validOptionalIPv4Prefix(rule.Source) && validOptionalIPv4Prefix(rule.Destination) &&
		(rule.Action == "allow" || rule.Action == "drop" || rule.Action == "reject")
}

func validOptionalIPv4Prefix(value string) bool {
	if value == "" {
		return true
	}
	prefix, err := netip.ParsePrefix(value)
	return err == nil && prefix.Addr().Is4() && prefix.String() == value && prefix.Masked() == prefix
}

func firewallChainOrder(chain string) int {
	switch chain {
	case "input":
		return 0
	case "forward":
		return 1
	case "output":
		return 2
	default:
		return -1
	}
}

func compareFirewallRank(a, b FirewallRule) int {
	if a.Chain != b.Chain {
		return firewallChainOrder(a.Chain) - firewallChainOrder(b.Chain)
	}
	return a.Priority - b.Priority
}
