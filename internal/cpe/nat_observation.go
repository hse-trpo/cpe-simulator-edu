package cpe

import (
	"net/netip"
	"time"
)

const natFixturePort = 8443

// NATProbeResult separates rule matches, forwarding decisions and the final first-flow result.
type NATProbeResult struct {
	Probe         string `json:"probe"`
	RuleID        *int64 `json:"ruleId"`
	FilterVerdict string `json:"filterVerdict"`
	Result        string `json:"result"`
	BeforeAddress string `json:"beforeAddress"`
	BeforePort    int    `json:"beforePort"`
	AfterAddress  string `json:"afterAddress"`
	AfterPort     int    `json:"afterPort"`
}

// NATObservation binds the fixed local probes to both configuration revisions and one clock.
type NATObservation struct {
	Revision         int64            `json:"revision"`
	FirewallRevision int64            `json:"firewallRevision"`
	ObservedAt       time.Time        `json:"observedAt"`
	WANAddress       string           `json:"wanAddress"`
	Probes           []NATProbeResult `json:"probes"`
}

type natProbe struct {
	name            string
	ingress         bool
	packet          modeledPacket
	protocol        string
	destinationPort int
	sourcePort      int
}

// NATObservation evaluates the declared probes using one detached pair of rule revisions.
func (c Catalog) NATObservation(id string, state NATState, firewall FirewallState, at time.Time) (NATObservation, bool) {
	mode := c.variant(id)
	if !supportsFiltering(mode) {
		return NATObservation{}, false
	}
	wanAddress := natWANAddress
	if mode == filteringNoWAN {
		wanAddress = ""
	}
	localClient := netip.MustParseAddr("192.0.2.40")
	externalClient := netip.MustParseAddr("203.0.113.47")
	wan := netip.MustParseAddr(natWANAddress)
	incoming := modeledPacket{chain: "forward", source: externalClient, destination: wan}
	outgoing := modeledPacket{chain: "forward", source: localClient, destination: externalClient}
	probes := []natProbe{
		{name: "inbound_tcp", ingress: true, packet: incoming, protocol: "tcp", destinationPort: natFixturePort},
		{name: "inbound_udp", ingress: true, packet: incoming, protocol: "udp", destinationPort: natFixturePort},
		{name: "outbound_tcp", packet: outgoing, protocol: "tcp", destinationPort: 443, sourcePort: 49152},
	}
	view := NATObservation{
		Revision: max(1, state.Revision), FirewallRevision: max(1, firewall.Revision),
		ObservedAt: at, WANAddress: wanAddress, Probes: make([]NATProbeResult, 0, len(probes)),
	}
	matchers := firewallMatchers(firewall.Rules)
	for _, probe := range probes {
		view.Probes = append(view.Probes, observeNATProbe(probe, wanAddress, state.Rules, matchers))
	}
	return view, true
}

func observeNATProbe(probe natProbe, wanAddress string, rules []NATRule, filters []firewallMatcher) NATProbeResult {
	packet := probe.packet
	result := NATProbeResult{Probe: probe.name, BeforeAddress: packet.source.String(), BeforePort: probe.sourcePort}
	if probe.ingress {
		result.BeforeAddress, result.BeforePort = packet.destination.String(), probe.destinationPort
	}

	policy := firewallPolicies()[firewallChainOrder(packet.chain)]
	if packet.trustedManagement && policy.ManagementGuard {
		result.FilterVerdict = filterPacket(policy, filters, packet).action
		result.Result = "management_preserved"
		return result
	}
	if probe.ingress && wanAddress == "" {
		result.Result = "wan_address_unavailable"
		return result
	}

	// Ingress translates the destination before Forward. A probe without DNAT
	// addresses the router itself. Source rewriting is only reached after Forward.
	if probe.ingress {
		rule, matched := matchNATRule(probe, rules)
		if !matched {
			result.Result = "no_rule"
			return result
		}
		result.RuleID = &rule.ID
		packet.destination = netip.MustParseAddr(rule.Target)
		result.AfterAddress, result.AfterPort = rule.Target, probe.destinationPort
		if rule.TargetPort != 0 {
			result.AfterPort = rule.TargetPort
		}
		result.FilterVerdict = filterPacket(policy, filters, packet).action
		result.Result = "translated"
		if result.FilterVerdict != "allow" {
			result.Result = "filter_blocked"
		}
		return result
	}

	result.FilterVerdict = filterPacket(policy, filters, packet).action
	if result.FilterVerdict != "allow" {
		result.Result = "filter_blocked"
		return result
	}
	rule, matched := matchNATRule(probe, rules)
	if !matched {
		result.Result = "no_rule"
		return result
	}
	result.RuleID = &rule.ID
	target := rule.Target
	if rule.Action == natMasquerade {
		target = wanAddress
	}
	if target == "" {
		result.Result = "wan_address_unavailable"
		return result
	}
	result.AfterAddress, result.AfterPort, result.Result = target, probe.sourcePort, "translated"
	return result
}

func matchNATRule(probe natProbe, rules []NATRule) (NATRule, bool) {
	for _, rule := range rules {
		if !rule.Enabled || probe.ingress != (rule.Action == natDestination) {
			continue
		}
		if rule.Source != "" && !netip.MustParsePrefix(rule.Source).Contains(probe.packet.source) {
			continue
		}
		if probe.ingress && (rule.Destination != probe.packet.destination.String() ||
			rule.Protocol != "" && (rule.Protocol != probe.protocol || rule.ExternalPort != probe.destinationPort)) {
			continue
		}
		return rule, true
	}
	return NATRule{}, false
}
