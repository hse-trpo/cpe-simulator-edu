package cpe

// InterfaceMTUKind identifies the isolated LAN test interface operation.
const InterfaceMTUKind = "config.interface_mtu"

// InterfaceMTU stores the MTU with a revision owned by this interface.
type InterfaceMTU struct {
	Revision int64 `json:"revision"`
	MTU      int   `json:"mtu"`
}

// InterfaceMTUChange carries the comparison token and the new value.
type InterfaceMTUChange struct {
	InterfaceID      string `json:"interfaceId"`
	ExpectedRevision int64  `json:"expectedRevision"`
	MTU              int    `json:"mtu"`
}

// A missing entry in a legacy journal represents the fixture baseline.
func initialInterfaceMTU(current InterfaceMTU) InterfaceMTU {
	if current.Revision == 0 {
		return InterfaceMTU{Revision: 1, MTU: 1500}
	}
	return current
}

// ApplyInterfaceMTU compares the actual revision of the isolated data interface.
// The control connection is outside this simulated path.
func (c Catalog) ApplyInterfaceMTU(id, scenario string, intent InterfaceMTUChange, current InterfaceMTU) (InterfaceMTU, string) {
	current = initialInterfaceMTU(current)
	switch {
	case c.variant(id) != ethernet || intent.InterfaceID != "lan1":
		return current, "device_unsupported"
	case scenario == "refused":
		return current, "actuator_refused"
	case intent.ExpectedRevision != current.Revision:
		return current, "obsolete_configuration"
	case current.Revision >= (1<<53)-1 || intent.MTU < 1280 || intent.MTU > 1500:
		return current, "invalid_interface_mtu"
	case intent.MTU == current.MTU:
		return current, "configuration_unchanged"
	default:
		return InterfaceMTU{Revision: current.Revision + 1, MTU: intent.MTU}, "applied"
	}
}

// Interface is the simulated device's current interface configuration and link.
type Interface struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	Revision  int64    `json:"revision"`
	MTU       int      `json:"mtu"`
	Link      string   `json:"link"`
	SpeedMbps int      `json:"speedMbps"`
	Addresses []string `json:"addresses"`
}

// Interfaces exposes the isolated data interface on devices with the ethernet variant.
func (c Catalog) Interfaces(id string, state InterfaceMTU) []Interface {
	mode := c.variant(id)
	if mode != ethernet && mode != switching {
		return []Interface{}
	}
	if mode == switching {
		// The switching fixture does not admit v3 port mutations.
		state = InterfaceMTU{}
	}
	state = initialInterfaceMTU(state)
	ports := []Interface{{ID: "lan1", Kind: "ethernet", Revision: state.Revision, MTU: state.MTU, Link: "up",
		SpeedMbps: 1000, Addresses: []string{"192.0.2.1/24"}}}
	if mode == switching {
		ports = append(ports, Interface{ID: "lan2", Kind: "ethernet", Revision: 1, MTU: 1500, Link: "up",
			SpeedMbps: 1000, Addresses: []string{}})
	}
	return ports
}
