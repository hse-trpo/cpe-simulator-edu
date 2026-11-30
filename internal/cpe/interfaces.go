package cpe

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

// Interfaces exposes the extended interface capability on Alpha only.
func Interfaces(id string) []Interface {
	if id != "10000000-0000-4000-8000-000000000001" {
		return []Interface{}
	}
	return []Interface{{ID: "lan1", Kind: "ethernet", Revision: 1, MTU: 1500, Link: "up",
		SpeedMbps: 1000, Addresses: []string{"192.0.2.1/24"}}}
}
