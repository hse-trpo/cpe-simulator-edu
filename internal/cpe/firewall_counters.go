package cpe

import (
	"net/netip"
	"time"
)

const firewallObservationWindow = 30 * time.Second

// FirewallCounter aggregates only synthetic packet events for one decision.
type FirewallCounter struct {
	Chain   string `json:"chain"`
	Kind    string `json:"kind"`
	RuleID  *int64 `json:"ruleId"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

// FirewallCounters contains ordered aggregates from one rule revision and UTC window.
type FirewallCounters struct {
	Revision   int64             `json:"revision"`
	ObservedAt time.Time         `json:"observedAt"`
	StartedAt  *time.Time        `json:"startedAt"`
	EndedAt    *time.Time        `json:"endedAt"`
	Rows       []FirewallCounter `json:"rows"`
}

type modeledPacket struct {
	chain             string
	source            netip.Addr
	destination       netip.Addr
	bytes             int64
	trustedManagement bool
}

type firewallDecision struct {
	kind   string
	ruleID int64
	action string
}

type firewallMatcher struct {
	rule                FirewallRule
	source, destination netip.Prefix
}

func firewallMatchers(rules []FirewallRule) []firewallMatcher {
	matchers := make([]firewallMatcher, 0, len(rules))
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		source, _ := netip.ParsePrefix(rule.Source)
		destination, _ := netip.ParsePrefix(rule.Destination)
		matchers = append(matchers, firewallMatcher{rule, source, destination})
	}
	return matchers
}

func filterPacket(policy FirewallPolicy, rules []firewallMatcher, packet modeledPacket) firewallDecision {
	// Only the internal fixture can mark management traffic. Address matches alone cannot bypass rules.
	if policy.ManagementGuard && packet.trustedManagement {
		return firewallDecision{kind: "guard", action: "allow"}
	}
	for _, matcher := range rules {
		if matcher.rule.Chain == packet.chain &&
			(!matcher.source.IsValid() || matcher.source.Contains(packet.source)) &&
			(!matcher.destination.IsValid() || matcher.destination.Contains(packet.destination)) {
			return firewallDecision{kind: "rule", ruleID: matcher.rule.ID, action: matcher.rule.Action}
		}
	}
	return firewallDecision{kind: "default", action: policy.DefaultAction}
}

func firewallPackets() []modeledPacket {
	controller := netip.MustParseAddr("192.0.2.10")
	router := netip.MustParseAddr("198.51.100.1")
	client := netip.MustParseAddr("203.0.113.47")
	return []modeledPacket{
		{"input", controller, router, 100, true},
		{"input", controller, router, 120, false},
		{"input", client, router, 140, false},
		{"forward", client, controller, 180, false},
		{"output", router, controller, 200, true},
		{"output", router, controller, 220, false},
		{"output", router, client, 240, false},
	}
}

// FirewallCounters observes a bounded, reproducible event window without host network I/O.
func (c Catalog) FirewallCounters(id string, state FirewallState, at time.Time) (FirewallCounters, bool) {
	if !supportsFiltering(c.variant(id)) {
		return FirewallCounters{}, false
	}
	view := FirewallCounters{Revision: max(1, state.Revision), ObservedAt: at, Rows: []FirewallCounter{}}
	if state.AppliedAt.IsZero() || at.Before(state.AppliedAt) {
		return view, true
	}
	first, last := state.AppliedAt, at
	if limit := first.Add(firewallObservationWindow); last.After(limit) {
		last = limit
	}
	view.StartedAt, view.EndedAt = &first, &last
	return countFirewallEvents(view, state.Rules, int64(last.Sub(first)/time.Second)), true
}

func countFirewallEvents(view FirewallCounters, rules []FirewallRule, intervals int64) FirewallCounters {
	policies := firewallPolicies()
	type counterKey struct {
		chain, kind string
		ruleID      int64
	}
	indexes := make(map[counterKey]int, len(policies)*2+len(rules))
	add := func(chain, kind string, ruleID int64) {
		indexes[counterKey{chain, kind, ruleID}] = len(view.Rows)
		row := FirewallCounter{Chain: chain, Kind: kind}
		if kind == "rule" {
			row.RuleID = &ruleID
		}
		view.Rows = append(view.Rows, row)
	}
	for _, policy := range policies {
		if policy.ManagementGuard {
			add(policy.Chain, "guard", 0)
		}
		for _, rule := range rules {
			if rule.Chain == policy.Chain {
				add(policy.Chain, "rule", rule.ID)
			}
		}
		add(policy.Chain, "default", 0)
	}
	matchers := firewallMatchers(rules)
	for _, packet := range firewallPackets() {
		decision := filterPacket(policies[firewallChainOrder(packet.chain)], matchers, packet)
		row := &view.Rows[indexes[counterKey{packet.chain, decision.kind, decision.ruleID}]]
		row.Packets += intervals
		row.Bytes += intervals * packet.bytes
	}
	return view
}
