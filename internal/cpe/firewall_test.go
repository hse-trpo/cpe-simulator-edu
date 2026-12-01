package cpe

import (
	"reflect"
	"testing"
	"time"
)

func TestFirewallCountsTheFirstMatchWithoutWeakeningManagement(t *testing.T) {
	catalog := Catalog{devices: map[string]variant{configuredID: filtering}}
	at := time.Unix(1000, 0).UTC()
	initial, _ := catalog.FirewallCounters(configuredID, FirewallState{}, at)
	if initial.StartedAt != nil || len(initial.Rows) != 0 {
		t.Fatalf("initial unknown window was presented as zero: %+v", initial)
	}
	state := FirewallState{}
	add := func(rule FirewallRuleConfig, revision, wantID int64) {
		t.Helper()
		next, id, code := catalog.ApplyFirewall(configuredID, "success", FirewallIntent{revision, "save_rule", 0, &rule}, state, at)
		if code != "applied" || id != wantID {
			t.Fatalf("expected new rule %d, received %d %s", wantID, id, code)
		}
		state = next
	}
	input := FirewallRuleConfig{Chain: "input", Priority: 20, Name: "Drop ordinary input", Action: "drop", Enabled: true}
	controller := FirewallRuleConfig{Chain: "input", Priority: 10, Name: "Allow ordinary controller address", Source: "192.0.2.10/32", Action: "allow", Enabled: true}
	output := FirewallRuleConfig{Chain: "output", Priority: 20, Name: "Reject ordinary output", Action: "reject", Enabled: true}
	add(input, 1, 1)
	add(controller, 2, 2)
	add(output, 3, 3)
	first, _ := catalog.FirewallCounters(configuredID, state, at.Add(2500*time.Millisecond))
	replayed, _ := catalog.FirewallCounters(configuredID, state, at.Add(2500*time.Millisecond))
	if !reflect.DeepEqual(first, replayed) || !state.Valid() || first.Revision != 4 {
		t.Fatalf("counter reads changed state, row identity or revision: %+v / %+v", first, replayed)
	}
	assertFirewallCount(t, first, "input", "guard", 0, 2, 200)
	assertFirewallCount(t, first, "input", "rule", 2, 2, 240)
	assertFirewallCount(t, first, "input", "rule", 1, 2, 280)
	assertFirewallCount(t, first, "forward", "default", 0, 2, 360)
	assertFirewallCount(t, first, "output", "guard", 0, 2, 400)
	assertFirewallCount(t, first, "output", "rule", 3, 4, 920)
	assertFirewallCount(t, first, "output", "default", 0, 0, 0)
	matchers := firewallMatchers(state.Rules)
	sameAddresses := firewallPackets()[5]
	if got := filterPacket(firewallPolicies()[2], matchers, sameAddresses); got.ruleID != 3 || got.action != "reject" {
		t.Fatalf("ordinary reply bypassed operator filtering: %+v", got)
	}

	input.Priority = 10
	if _, _, code := catalog.ApplyFirewall(configuredID, "success", FirewallIntent{4, "save_rule", 1, &input}, state, at); code != "firewall_priority_conflict" {
		t.Fatalf("expected atomic refusal of occupied operator rank: %s", code)
	}
	input.Priority = 5
	at = at.Add(10 * time.Second)
	state, _, _ = catalog.ApplyFirewall(configuredID, "success", FirewallIntent{4, "save_rule", 1, &input}, state, at)
	second, _ := catalog.FirewallCounters(configuredID, state, at.Add(50*time.Second))
	if second.Revision != 5 || !second.EndedAt.Equal(at.Add(firewallObservationWindow)) {
		t.Fatalf("counters crossed windows or revisions: %+v", second)
	}
	assertFirewallCount(t, second, "input", "guard", 0, 30, 3000)
	assertFirewallCount(t, second, "input", "rule", 2, 0, 0)
	assertFirewallCount(t, second, "input", "rule", 1, 60, 7800)

	input.Enabled = false
	state, _, _ = catalog.ApplyFirewall(configuredID, "success", FirewallIntent{5, "save_rule", 1, &input}, state, at)
	disabled, _ := catalog.FirewallCounters(configuredID, state, at.Add(time.Second))
	assertFirewallCount(t, disabled, "input", "rule", 1, 0, 0)
	assertFirewallCount(t, disabled, "input", "default", 0, 1, 140)

	state, _, _ = catalog.ApplyFirewall(configuredID, "success", FirewallIntent{6, "delete_rule", 2, nil}, state, at)
	add(controller, 7, 4)
}

func assertFirewallCount(t *testing.T, data FirewallCounters, chain, kind string, id, packets, bytes int64) {
	t.Helper()
	for _, row := range data.Rows {
		exactID := row.RuleID == nil && id == 0 || row.RuleID != nil && *row.RuleID == id
		if row.Chain == chain && row.Kind == kind && exactID {
			if row.Packets != packets || row.Bytes != bytes {
				t.Fatalf("wrong count for %s/%s/%d: %+v", chain, kind, id, row)
			}
			return
		}
	}
	t.Fatalf("missing counter %s/%s/%d", chain, kind, id)
}

func TestFirewallRefusesGuardReplacementAndUnmaskedPrefixes(t *testing.T) {
	catalog := Catalog{devices: map[string]variant{configuredID: filtering}}
	state := FirewallState{}
	at := time.Unix(1000, 0).UTC()
	rule := FirewallRuleConfig{Chain: "input", Priority: 0, Name: "Pretend guard", Action: "allow", Enabled: true}
	for _, attempted := range []FirewallIntent{
		{1, "save_rule", 0, &rule},
		{1, "delete_rule", 0, nil},
		{1, "save_rule", 0, &FirewallRuleConfig{Chain: "input", Priority: 1, Name: "Wrong IPv4 mask", Source: "192.0.2.5/24", Action: "drop", Enabled: true}},
		{1, "save_rule", 0, &FirewallRuleConfig{Chain: "input", Priority: 1, Name: "Wrong family", Source: "2001:db8::/32", Action: "drop", Enabled: true}},
	} {
		result, id, code := catalog.ApplyFirewall(configuredID, "success", attempted, state, at)
		if code != "invalid_firewall_change" || id != 0 || result.Revision != 0 {
			t.Fatalf("unsafe firewall edit applied: %+v %s", result, code)
		}
	}
}
