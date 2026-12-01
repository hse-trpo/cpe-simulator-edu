package cpe

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

// ServiceAccessChangeKind changes one policy of a declared administrative service.
const ServiceAccessChangeKind = "config.service_access"

const (
	adminListenAddress = "192.0.2.1"
	adminSourcePrefix  = "192.0.2.32/27"
)

// AdminService identifies a device-declared service and its closed default listener.
type AdminService struct {
	ID          string `json:"id"`
	Transport   string `json:"transport"`
	DefaultPort int    `json:"defaultPort"`
}

func adminServices() []AdminService {
	return []AdminService{{"https", "tcp", 443}, {"ssh", "tcp", 22}, {"api_tls", "tcp", 8729}, {"snmpv3", "udp", 161}}
}

func adminService(id string) (AdminService, bool) {
	for _, service := range adminServices() {
		if service.ID == id {
			return service, true
		}
	}
	return AdminService{}, false
}

// ServiceAccessPolicy holds one service's name, listener and restricted sources.
type ServiceAccessPolicy struct {
	Name    string `json:"name"`
	Port    int    `json:"port"`
	Source  string `json:"source"`
	Enabled bool   `json:"enabled"`
}

// ServiceAccessRow adds the immutable device identity to a configured policy.
type ServiceAccessRow struct {
	Service string `json:"service"`
	ServiceAccessPolicy
}

// ServiceAccessIntent changes or resets one policy against the current revision.
type ServiceAccessIntent struct {
	ExpectedRevision int64                `json:"expectedRevision"`
	Action           string               `json:"action"`
	Service          string               `json:"service"`
	Policy           *ServiceAccessPolicy `json:"policy"`
}

// Clone separates the editable policy from a stored command.
func (v ServiceAccessIntent) Clone() ServiceAccessIntent {
	if v.Policy != nil {
		policy := *v.Policy
		v.Policy = &policy
	}
	return v
}

// ServiceAccessState records only overrides of the closed device defaults.
type ServiceAccessState struct {
	Revision int64              `json:"revision"`
	Policies []ServiceAccessRow `json:"policies"`
}

// ServiceAccessSnapshot ties service policy, declared listener and Input revisions.
type ServiceAccessSnapshot struct {
	Revision         int64              `json:"revision"`
	FirewallRevision int64              `json:"firewallRevision"`
	ObservedAt       time.Time          `json:"observedAt"`
	ListenAddress    string             `json:"listenAddress"`
	SourcePrefix     string             `json:"sourcePrefix"`
	Services         []AdminService     `json:"services"`
	Policies         []ServiceAccessRow `json:"policies"`
}

// ServiceAccess reads declared capabilities and its current confirmed overrides.
func (c Catalog) ServiceAccess(id string, state ServiceAccessState, firewall FirewallState, at time.Time) (ServiceAccessSnapshot, bool) {
	if !supportsFiltering(c.variant(id)) {
		return ServiceAccessSnapshot{}, false
	}
	return ServiceAccessSnapshot{
		Revision: max(1, state.Revision), FirewallRevision: max(1, firewall.Revision), ObservedAt: at,
		ListenAddress: adminListenAddress, SourcePrefix: adminSourcePrefix, Services: adminServices(),
		Policies: append([]ServiceAccessRow{}, state.Policies...),
	}, true
}

func reservedServicePort(transport string, port int) bool {
	return port == 53 || transport == "tcp" && port == 10443 || transport == "udp" && port == 67
}

func validServicePolicy(service AdminService, policy ServiceAccessPolicy) bool {
	if policy.Port < 1 || policy.Port > 65535 || reservedServicePort(service.Transport, policy.Port) ||
		!validConfigLabel(policy.Name, 64) {
		return false
	}
	if policy.Source == "" {
		return !policy.Enabled
	}
	prefix, err := netip.ParsePrefix(policy.Source)
	zone := netip.MustParsePrefix(adminSourcePrefix)
	return err == nil && prefix.Addr().Is4() && prefix.String() == policy.Source && prefix.Masked() == prefix &&
		prefix.Bits() >= zone.Bits() && zone.Contains(prefix.Addr())
}

func policyPortConflict(rows []ServiceAccessRow, service AdminService, proposed ServiceAccessPolicy) bool {
	if !proposed.Enabled {
		return false
	}
	for _, existing := range rows {
		other, valid := adminService(existing.Service)
		if valid && other.ID != service.ID && other.Transport == service.Transport &&
			existing.Enabled && existing.Port == proposed.Port {
			return true
		}
	}
	return false
}

// Valid checks recovered service identities, overrides and listener ownership.
func (s ServiceAccessState) Valid() bool {
	if s.Revision < 2 || s.Revision > maxSafeRevision || len(s.Policies) > len(adminServices()) {
		return false
	}
	previous := ""
	for _, row := range s.Policies {
		service, ok := adminService(row.Service)
		if !ok || row.Service <= previous || !validServicePolicy(service, row.ServiceAccessPolicy) ||
			policyPortConflict(s.Policies, service, row.ServiceAccessPolicy) {
			return false
		}
		previous = row.Service
	}
	return true
}

// ApplyServiceAccess commits one override without altering Input, NAT or the NMS guard.
func (c Catalog) ApplyServiceAccess(id, scenario string, intent ServiceAccessIntent, old ServiceAccessState) (ServiceAccessState, string) {
	if !supportsFiltering(c.variant(id)) {
		return old, "device_unsupported"
	}
	if scenario == "refused" {
		return old, "actuator_refused"
	}
	revision := max(1, old.Revision)
	if revision != intent.ExpectedRevision {
		return old, "obsolete_configuration"
	}
	service, supported := adminService(intent.Service)
	if !supported || revision >= maxSafeRevision {
		return old, "invalid_service_policy"
	}
	index := slices.IndexFunc(old.Policies, func(row ServiceAccessRow) bool { return row.Service == intent.Service })
	next := ServiceAccessState{Revision: revision + 1, Policies: slices.Clone(old.Policies)}
	switch intent.Action {
	case "delete_policy":
		if intent.Policy != nil {
			return old, "invalid_service_policy"
		}
		if index < 0 {
			return old, "service_policy_missing"
		}
		next.Policies = slices.Delete(next.Policies, index, index+1)
	case "save_policy":
		if intent.Policy == nil || !validServicePolicy(service, *intent.Policy) {
			return old, "invalid_service_policy"
		}
		if policyPortConflict(old.Policies, service, *intent.Policy) {
			return old, "service_port_conflict"
		}
		if index < 0 {
			next.Policies = append(next.Policies, ServiceAccessRow{intent.Service, *intent.Policy})
			slices.SortFunc(next.Policies, func(a, b ServiceAccessRow) int { return strings.Compare(a.Service, b.Service) })
		} else {
			if old.Policies[index].ServiceAccessPolicy == *intent.Policy {
				return old, "service_policy_unchanged"
			}
			next.Policies[index].ServiceAccessPolicy = *intent.Policy
		}
	default:
		return old, "invalid_service_policy"
	}
	return next, "applied"
}
