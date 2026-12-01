package cpe

import (
	"net/netip"
	"testing"
	"time"
)

func TestServiceAccessPortsAndScopedRevision(t *testing.T) {
	const id = "fixture"
	catalog := Catalog{devices: map[string]variant{id: filtering}}
	policy := ServiceAccessPolicy{Name: "Administrative HTTPS", Port: 443, Source: "192.0.2.40/32", Enabled: true}
	intent := ServiceAccessIntent{ExpectedRevision: 1, Action: "save_policy", Service: "https", Policy: &policy}
	state, code := catalog.ApplyServiceAccess(id, "", intent, ServiceAccessState{})
	if code != "applied" || !state.Valid() {
		t.Fatalf("configuration = %+v, %s", state, code)
	}
	stale := intent
	stale.Service = "ssh"
	if _, code := catalog.ApplyServiceAccess(id, "", stale, state); code != "obsolete_configuration" {
		t.Fatalf("stale policy: %s", code)
	}
	for _, test := range []struct {
		name, service, want string
		mutate              func(*ServiceAccessPolicy)
	}{
		{"TCP duplicate", "ssh", "service_port_conflict", func(*ServiceAccessPolicy) {}},
		{"TCP versus UDP", "snmpv3", "applied", func(*ServiceAccessPolicy) {}},
		{"closed duplicate", "ssh", "applied", func(p *ServiceAccessPolicy) { p.Enabled = false }},
		{"reserved TCP port", "ssh", "invalid_service_policy", func(p *ServiceAccessPolicy) { p.Port = 10443 }},
		{"reserved UDP port", "snmpv3", "invalid_service_policy", func(p *ServiceAccessPolicy) { p.Port = 67 }},
		{"reserved fixed port", "https", "invalid_service_policy", func(p *ServiceAccessPolicy) { p.Port = 53 }},
		{"unknown service", "plaintext", "invalid_service_policy", func(*ServiceAccessPolicy) {}},
		{"host bits", "https", "invalid_service_policy", func(p *ServiceAccessPolicy) { p.Source = "192.0.2.40/27" }},
		{"whole LAN", "https", "invalid_service_policy", func(p *ServiceAccessPolicy) { p.Source = "192.0.2.0/24" }},
		{"WAN", "https", "invalid_service_policy", func(p *ServiceAccessPolicy) { p.Source = "198.51.100.1/32" }},
		{"controller", "https", "invalid_service_policy", func(p *ServiceAccessPolicy) { p.Source = "192.0.2.10/32" }},
		{"absent source", "https", "invalid_service_policy", func(p *ServiceAccessPolicy) { p.Source = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := policy
			test.mutate(&p)
			next, code := catalog.ApplyServiceAccess(id, "", ServiceAccessIntent{
				ExpectedRevision: state.Revision, Action: "save_policy", Service: test.service, Policy: &p,
			}, state)
			if code != test.want || (code == "applied" && !next.Valid()) {
				t.Fatalf("config = %+v, %s", next, code)
			}
			if code != "applied" && next.Revision != state.Revision {
				t.Fatal("refusal changed the revision")
			}
		})
	}
	closed := policy
	closed.Enabled = false
	conflict, code := catalog.ApplyServiceAccess(id, "", ServiceAccessIntent{state.Revision, "save_policy", "ssh", &closed}, state)
	if code != "applied" {
		t.Fatal(code)
	}
	if _, code := catalog.ApplyServiceAccess(id, "", ServiceAccessIntent{conflict.Revision, "save_policy", "ssh", &policy}, conflict); code != "service_port_conflict" {
		t.Fatalf("re-enable = %s", code)
	}
	reset, code := catalog.ApplyServiceAccess(id, "", ServiceAccessIntent{conflict.Revision, "delete_policy", "https", nil}, conflict)
	if code != "applied" || len(reset.Policies) != 1 || reset.Policies[0].Service != "ssh" {
		t.Fatalf("reset = %+v, %s", reset, code)
	}
}

func TestServiceAccessNeedsIndependentInputAndSourceAdmission(t *testing.T) {
	const id = "fixture"
	catalog := Catalog{devices: map[string]variant{id: filtering}}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	snapshot, ok := catalog.ServiceAccess(id, ServiceAccessState{}, FirewallState{}, now)
	if !ok || len(snapshot.Services) != 4 || len(snapshot.Policies) != 0 || snapshot.Revision != 1 {
		t.Fatalf("inventory = %+v", snapshot)
	}
	closed, _ := catalog.ObserveServiceAccess(id, ServiceAccessState{}, FirewallState{}, now)
	if closed.Rows[0].Probes[0].Result != "service_closed" {
		t.Fatalf("defaults = %+v", closed)
	}
	configured := ServiceAccessState{Revision: 2, Policies: []ServiceAccessRow{
		{"https", ServiceAccessPolicy{Name: "TLS", Port: 65535, Source: "192.0.2.40/32", Enabled: true}},
	}}
	blocked, _ := catalog.ObserveServiceAccess(id, configured, FirewallState{}, now)
	if blocked.Rows[0].Probes[0].Result != "input_blocked" || blocked.Rows[0].Probes[2].Result != "listener_mismatch" ||
		blocked.Rows[0].Probes[2].Port != 65534 {
		t.Fatalf("blocked = %+v", blocked.Rows[0])
	}
	firewall := FirewallState{Revision: 4, Rules: []FirewallRule{
		{1, FirewallRuleConfig{Chain: "input", Action: "allow", Enabled: true}},
	}}
	observed, _ := catalog.ObserveServiceAccess(id, configured, firewall, now)
	row := observed.Rows[0]
	wants := []string{"model_admitted", "source_denied", "listener_mismatch", "zone_denied", "zone_denied"}
	for i, probe := range row.Probes {
		if probe.Result != wants[i] {
			t.Fatalf("probe %+v, want %s", probe, wants[i])
		}
	}
	if observed.Revision != 2 || observed.FirewallRevision != 4 || row.Probes[3].Source != row.Probes[0].Source {
		t.Fatalf("binding = %+v", observed)
	}
	attempt := serviceAttempt{"wrong listener", "admin_lan", netip.MustParseAddr("192.0.2.40"),
		netip.MustParseAddr("192.0.2.2"), "tcp", 65535}
	https, _ := adminService("https")
	if got := observeService(attempt, https, configured.Policies[0].ServiceAccessPolicy, firewallMatchers(firewall.Rules)); got.Result != "listener_mismatch" {
		t.Fatalf("wrong listener = %+v", got)
	}
}
