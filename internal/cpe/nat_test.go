package cpe

import (
	"net/netip"
	"testing"
	"time"
)

func TestNATAdmissionAndSharedRevision(t *testing.T) {
	const id = "fixture"
	catalog := Catalog{devices: map[string]variant{id: filtering}}
	first := NATRuleConfig{Name: "HTTPS", Priority: 10, Action: natDestination, Interface: natWAN,
		Destination: natWANAddress, Protocol: "tcp", ExternalPort: 8443, Target: "192.0.2.40", TargetPort: 443, Enabled: true}
	intent := NATIntent{ExpectedRevision: 1, Action: "save_rule", Rule: &first}
	next, ruleID, code := catalog.ApplyNAT(id, "", intent, NATState{})
	if code != "applied" || ruleID != 1 || !next.Valid() {
		t.Fatalf("add = %+v id=%d code=%s", next, ruleID, code)
	}
	second := first
	second.Protocol, second.Priority = "udp", 20
	old := next
	intent.Rule = &second
	if state, _, code := catalog.ApplyNAT(id, "", intent, old); code != "obsolete_configuration" || state.Revision != old.Revision {
		t.Fatalf("stale add = %+v %s", state, code)
	}
	intent.ExpectedRevision = old.Revision
	next, ruleID, code = catalog.ApplyNAT(id, "", intent, old)
	if code != "applied" || ruleID != 2 || !next.Valid() {
		t.Fatalf("separate UDP = %+v id=%d code=%s", next, ruleID, code)
	}

	for _, test := range []struct {
		name, expected string
		mutate         func(*NATRuleConfig)
	}{
		{"duplicate enabled selector", "nat_selector_conflict", func(r *NATRuleConfig) { r.Source = "0.0.0.0/0" }},
		{"rank conflict", "nat_priority_conflict", func(r *NATRuleConfig) { r.Priority = 20; r.ExternalPort = 8444 }},
		{"outside LAN", "invalid_nat_change", func(r *NATRuleConfig) { r.Target = "203.0.113.47" }},
		{"guard address", "invalid_nat_change", func(r *NATRuleConfig) { r.Target = natController }},
		{"LAN router", "invalid_nat_change", func(r *NATRuleConfig) { r.Target = natLANRouter }},
		{"broadcast", "invalid_nat_change", func(r *NATRuleConfig) { r.Target = "192.0.2.255" }},
		{"LAN network", "invalid_nat_change", func(r *NATRuleConfig) { r.Target = "192.0.2.0" }},
		{"wrong ingress", "invalid_nat_change", func(r *NATRuleConfig) { r.Interface = "lan1" }},
		{"non-WAN address", "invalid_nat_change", func(r *NATRuleConfig) { r.Destination = "198.51.100.2" }},
		{"wrong port", "invalid_nat_change", func(r *NATRuleConfig) { r.TargetPort = 65536 }},
		{"noncanonical selector", "invalid_nat_change", func(r *NATRuleConfig) { r.Source = "192.0.2.12/24" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := first
			fake.Priority = 30
			test.mutate(&fake)
			change := NATIntent{ExpectedRevision: next.Revision, Action: "save_rule", Rule: &fake}
			got, id, code := catalog.ApplyNAT(id, "", change, next)
			if id != 0 || code != test.expected || got.Revision != next.Revision || len(got.Rules) != 2 {
				t.Fatalf("add = %+v id=%d code=%s", got, id, code)
			}
		})
	}
	deleteFirst := NATIntent{ExpectedRevision: next.Revision, Action: "delete_rule", RuleID: 1}
	deleted, ruleID, code := catalog.ApplyNAT(id, "", deleteFirst, next)
	if code != "applied" || ruleID != 1 || len(deleted.Rules) != 1 || deleted.Rules[0].ID != 2 {
		t.Fatalf("delete = %+v id=%d code=%s", deleted, ruleID, code)
	}
	addAgain := NATIntent{ExpectedRevision: deleted.Revision, Action: "save_rule", Rule: &first}
	restored, ruleID, code := catalog.ApplyNAT(id, "", addAgain, deleted)
	if code != "applied" || ruleID != 3 || !restored.Valid() || old.Rules[0].ID != 1 {
		t.Fatalf("new identity = %+v id=%d code=%s", restored, ruleID, code)
	}
}

func TestNATObservesOrderedTranslationAndForwardIndependently(t *testing.T) {
	const normal, noWAN = "ready", "no_address"
	catalog := Catalog{devices: map[string]variant{normal: filtering, noWAN: filteringNoWAN}}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	port := NATRule{1, NATRuleConfig{Action: natDestination, Destination: natWANAddress, Protocol: "tcp",
		ExternalPort: 8443, Target: "192.0.2.40", TargetPort: 443, Enabled: true}}
	fallback := NATRule{2, NATRuleConfig{Action: natDestination, Destination: natWANAddress, Target: "192.0.2.41", Enabled: true}}
	source := NATRule{3, NATRuleConfig{Action: natMasquerade, Enabled: true}}
	state := NATState{Revision: 4, LastRuleID: 3, Rules: []NATRule{port, fallback, source}}
	blocked, supported := catalog.NATObservation(normal, state, FirewallState{}, now)
	assertProbe := func(row NATProbeResult, result string, ruleID int64, after string, port int, verdict string) {
		t.Helper()
		var actualID int64
		if row.RuleID != nil {
			actualID = *row.RuleID
		}
		if row.Result != result || actualID != ruleID || row.AfterAddress != after || row.AfterPort != port || row.FilterVerdict != verdict {
			t.Fatalf("probe %+v, want %s %d %s %d %s", row, result, ruleID, after, port, verdict)
		}
	}
	if !supported || blocked.Revision != 4 || blocked.FirewallRevision != 1 || !blocked.ObservedAt.Equal(now) {
		t.Fatalf("incorrect provenance %+v", blocked)
	}
	assertProbe(blocked.Probes[0], "filter_blocked", 1, "192.0.2.40", 443, "drop")
	assertProbe(blocked.Probes[1], "filter_blocked", 2, "192.0.2.41", 8443, "drop")
	assertProbe(blocked.Probes[2], "filter_blocked", 0, "", 0, "drop")

	firewall := FirewallState{Revision: 3, Rules: []FirewallRule{
		{1, FirewallRuleConfig{Chain: "forward", Action: "allow", Enabled: true, Destination: "192.0.2.40/32"}},
		{2, FirewallRuleConfig{Chain: "forward", Action: "allow", Enabled: true, Source: "192.0.2.40/32"}},
	}}
	confirmed, _ := catalog.NATObservation(normal, state, firewall, now)
	assertProbe(confirmed.Probes[0], "translated", 1, "192.0.2.40", 443, "allow")
	assertProbe(confirmed.Probes[1], "filter_blocked", 2, "192.0.2.41", 8443, "drop")
	assertProbe(confirmed.Probes[2], "translated", 3, natWANAddress, 49152, "allow")
	unavailable, ok := catalog.NATObservation(noWAN, state, firewall, now)
	if !ok || unavailable.WANAddress != "" || unavailable.FirewallRevision != 3 {
		t.Fatalf("no WAN still supports the model: %+v", unavailable)
	}
	assertProbe(unavailable.Probes[0], "wan_address_unavailable", 0, "", 0, "")
	assertProbe(unavailable.Probes[2], "wan_address_unavailable", 3, "", 0, "allow")
	state.Rules[2].Action, state.Rules[2].Target = natSource, "198.51.100.3"
	fixed, _ := catalog.NATObservation(normal, state, firewall, now)
	assertProbe(fixed.Probes[2], "translated", 3, "198.51.100.3", 49152, "allow")
}

func TestNATManagementClassBypassesBothDirections(t *testing.T) {
	firewall := firewallMatchers([]FirewallRule{
		{1, FirewallRuleConfig{Chain: "input", Action: "drop", Enabled: true}},
		{2, FirewallRuleConfig{Chain: "output", Action: "drop", Enabled: true}},
	})
	rules := []NATRule{
		{1, NATRuleConfig{Action: natDestination, Enabled: true, Destination: natWANAddress, Target: "192.0.2.40"}},
		{2, NATRuleConfig{Action: natMasquerade, Enabled: true}},
	}
	for _, chain := range []string{"input", "output"} {
		probe := natProbe{ingress: chain == "input", packet: modeledPacket{chain: chain,
			source: netip.MustParseAddr(natController), destination: netip.MustParseAddr(natWANAddress), trustedManagement: true}}
		if got := observeNATProbe(probe, natWANAddress, rules, firewall); got.Result != "management_preserved" || got.RuleID != nil || got.FilterVerdict != "allow" {
			t.Fatalf("guard %s = %+v", chain, got)
		}
		probe.packet.trustedManagement = false
		if got := observeNATProbe(probe, natWANAddress, rules, firewall); got.Result != "filter_blocked" || got.FilterVerdict != "drop" {
			t.Fatalf("ordinary %s = %+v", chain, got)
		}
	}
}
