package cpe

import (
	"net/netip"
	"slices"
	"time"
)

// ServiceProbe describes a fixed ordinary client attempt with no credentials.
type ServiceProbe struct {
	Probe        string `json:"probe"`
	Source       string `json:"source"`
	Port         int    `json:"port"`
	InputVerdict string `json:"inputVerdict"`
	Result       string `json:"result"`
}

// ServiceAccessObservationRow identifies the exact modeled listener and results.
type ServiceAccessObservationRow struct {
	Service   string         `json:"service"`
	Transport string         `json:"transport"`
	Port      int            `json:"port"`
	Enabled   bool           `json:"enabled"`
	Probes    []ServiceProbe `json:"probes"`
}

// ServiceAccessObservation pairs one policy and Input revision under a shared clock.
type ServiceAccessObservation struct {
	Revision         int64                         `json:"revision"`
	FirewallRevision int64                         `json:"firewallRevision"`
	ObservedAt       time.Time                     `json:"observedAt"`
	ListenAddress    string                        `json:"listenAddress"`
	Rows             []ServiceAccessObservationRow `json:"rows"`
}

type serviceAttempt struct {
	name        string
	ingress     string
	source      netip.Addr
	destination netip.Addr
	transport   string
	port        int
}

func (attempt serviceAttempt) matches(service AdminService, port int) bool {
	return attempt.destination.String() == adminListenAddress && attempt.transport == service.Transport && attempt.port == port
}

func observeService(attempt serviceAttempt, service AdminService, policy ServiceAccessPolicy, filters []firewallMatcher) ServiceProbe {
	result := ServiceProbe{Probe: attempt.name, Source: attempt.source.String(), Port: attempt.port}
	if attempt.ingress != "admin_lan" {
		result.Result = "zone_denied"
		return result
	}
	if !policy.Enabled {
		result.Result = "service_closed"
		return result
	}
	if !attempt.matches(service, policy.Port) {
		result.Result = "listener_mismatch"
		return result
	}
	input := firewallPolicies()[firewallChainOrder("input")]
	packet := modeledPacket{chain: "input", source: attempt.source, destination: attempt.destination}
	result.InputVerdict = filterPacket(input, filters, packet).action
	if result.InputVerdict != "allow" {
		result.Result = "input_blocked"
		return result
	}
	if !netip.MustParsePrefix(policy.Source).Contains(attempt.source) {
		result.Result = "source_denied"
		return result
	}
	result.Result = "model_admitted"
	return result
}

// ObserveServiceAccess evaluates a closed fixture set without opening listeners.
func (c Catalog) ObserveServiceAccess(id string, state ServiceAccessState, firewall FirewallState, at time.Time) (ServiceAccessObservation, bool) {
	if !supportsFiltering(c.variant(id)) {
		return ServiceAccessObservation{}, false
	}
	services := adminServices()
	view := ServiceAccessObservation{
		Revision: max(1, state.Revision), FirewallRevision: max(1, firewall.Revision),
		ObservedAt: at, ListenAddress: adminListenAddress, Rows: make([]ServiceAccessObservationRow, 0, len(services)),
	}
	filters := firewallMatchers(firewall.Rules)
	listener := netip.MustParseAddr(adminListenAddress)
	primary := netip.MustParseAddr("192.0.2.40")
	secondary := netip.MustParseAddr("192.0.2.47")
	for _, service := range services {
		policy := ServiceAccessPolicy{Port: service.DefaultPort}
		index := slices.IndexFunc(state.Policies, func(row ServiceAccessRow) bool { return row.Service == service.ID })
		if index >= 0 {
			policy = state.Policies[index].ServiceAccessPolicy
		}
		otherPort := policy.Port + 1
		if otherPort > 65535 {
			otherPort = policy.Port - 1
		}
		attempts := []serviceAttempt{
			{"admin_primary", "admin_lan", primary, listener, service.Transport, policy.Port},
			{"admin_secondary", "admin_lan", secondary, listener, service.Transport, policy.Port},
			{"wrong_port", "admin_lan", primary, listener, service.Transport, otherPort},
			{"same_address_wan", "wan", primary, listener, service.Transport, policy.Port},
			{"same_address_dmz", "dmz", primary, listener, service.Transport, policy.Port},
		}
		row := ServiceAccessObservationRow{service.ID, service.Transport, policy.Port, policy.Enabled, make([]ServiceProbe, 0, len(attempts))}
		for _, attempt := range attempts {
			row.Probes = append(row.Probes, observeService(attempt, service, policy, filters))
		}
		view.Rows = append(view.Rows, row)
	}
	return view, true
}
