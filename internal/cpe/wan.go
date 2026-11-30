package cpe

import (
	"encoding/binary"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// WANChangeKind identifies one wired uplink operation.
const WANChangeKind = "config.wan"

const leaseDelay = 500 * time.Millisecond
const leaseRenewal = 2500 * time.Millisecond
const leaseDuration = 4 * time.Second

// WANConfig separates configured addressing from device observations.
type WANConfig struct {
	Name      string `json:"name"`
	Interface string `json:"interface"`
	Mode      string `json:"mode"`
	Address   string `json:"address"`
	Gateway   string `json:"gateway"`
	Distance  int    `json:"distance"`
	Enabled   bool   `json:"enabled"`
}

// WANIntent changes one channel against its observed configuration revision.
type WANIntent struct {
	ExpectedRevision int64      `json:"expectedRevision"`
	Action           string     `json:"action"`
	Key              string     `json:"key"`
	Channel          *WANConfig `json:"channel"`
}

// WANState atomically persists the revision and the restartable device schedule.
type WANState struct {
	Revision int64        `json:"revision"`
	Channels []WANChannel `json:"channels"`
}

// WANChannel carries the configured channel and the start of acquisition.
type WANChannel struct {
	WANConfig
	ConfiguredAt time.Time `json:"configuredAt"`
}

// WANLease is the synthetic provider's separately observed DHCP assignment.
type WANLease struct {
	Address    string    `json:"address"`
	Gateway    string    `json:"gateway"`
	ObservedAt time.Time `json:"observedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

// WANObservation reports configuration, address, link and chosen route separately.
type WANObservation struct {
	WANConfig
	Link             string    `json:"link"`
	AddressStatus    string    `json:"addressStatus"`
	EffectiveAddress string    `json:"effectiveAddress"`
	EffectiveGateway string    `json:"effectiveGateway"`
	Lease            *WANLease `json:"lease"`
	Selected         bool      `json:"selected"`
}

// WANSnapshot is one observation of all channels on the wired fixture.
type WANSnapshot struct {
	Revision   int64            `json:"revision"`
	Ports      []string         `json:"ports"`
	ObservedAt time.Time        `json:"observedAt"`
	Channels   []WANObservation `json:"channels"`
}

var wanName = regexp.MustCompile(`^[\p{L}][\p{L}\p{N} ._-]{0,31}$`)

func uplinkPorts() []string { return []string{"wan1", "wan2"} }

// WAN observes the fixture's DHCP provider without treating route selection as
// a measurement of external connectivity. The schedule survives a restart.
func (c Catalog) WAN(id string, state WANState, now time.Time) (WANSnapshot, bool) {
	if c.variant(id) != wired {
		return WANSnapshot{}, false
	}
	view := WANSnapshot{Revision: state.Revision, Ports: uplinkPorts(), ObservedAt: now,
		Channels: make([]WANObservation, 0, len(state.Channels))}
	if view.Revision == 0 {
		view.Revision = 1
	}
	best := -1
	for _, row := range state.Channels {
		observed := WANObservation{WANConfig: row.WANConfig, Link: "up", AddressStatus: "disabled"}
		if row.Enabled {
			if row.Mode == "static" {
				observed.AddressStatus, observed.EffectiveAddress, observed.EffectiveGateway = "static", row.Address, row.Gateway
			} else {
				observeLease(&observed, row.ConfiguredAt, now)
			}
		}
		if observed.EffectiveAddress != "" && (best == -1 || observed.Distance < view.Channels[best].Distance) {
			best = len(view.Channels)
		}
		view.Channels = append(view.Channels, observed)
	}
	if best >= 0 {
		view.Channels[best].Selected = true
	}
	return view, true
}

func observeLease(row *WANObservation, start, now time.Time) {
	acquired := start.Add(leaseDelay)
	if now.Before(acquired) {
		row.AddressStatus = "acquiring"
		return
	}
	if renewed := start.Add(leaseRenewal); !now.Before(renewed) {
		acquired = renewed
	}
	address, gateway := fixtureLease(row.Interface)
	row.Lease = &WANLease{Address: address, Gateway: gateway, ObservedAt: acquired, ExpiresAt: acquired.Add(leaseDuration)}
	if !now.Before(row.Lease.ExpiresAt) {
		row.AddressStatus = "expired"
		return
	}
	row.AddressStatus, row.EffectiveAddress, row.EffectiveGateway = "leased", address, gateway
}

func fixtureLease(port string) (string, string) {
	if port == "wan1" {
		return "192.0.2.10/24", "192.0.2.1"
	}
	return "198.51.100.10/24", "198.51.100.1"
}

// ApplyWAN applies one guarded change to the dedicated uplink domain.
func (c Catalog) ApplyWAN(id, scenario string, intent WANIntent, state WANState, lan LANState, now time.Time) (WANState, string) {
	view, supported := c.WAN(id, state, now)
	switch {
	case !supported:
		return state, "device_unsupported"
	case scenario == "refused":
		return state, "actuator_refused"
	case view.Revision != intent.ExpectedRevision:
		return state, "obsolete_configuration"
	case view.Revision >= maxSafeRevision:
		return state, "invalid_wan_change"
	}
	rows := append([]WANChannel{}, state.Channels...)
	index := slices.IndexFunc(rows, func(row WANChannel) bool { return row.Name == intent.Key })
	if intent.Key != "" && index < 0 {
		return state, "invalid_wan_change"
	}
	switch intent.Action {
	case "delete_channel":
		if index < 0 || intent.Channel != nil {
			return state, "invalid_wan_change"
		}
		rows = slices.Delete(rows, index, 1+index)
	case "save_channel":
		config := intent.Channel
		if !validWAN(config) {
			return state, "invalid_wan_change"
		}
		if lan.Config != nil && lanWANConflict(lan.Config.Address, *config) {
			return state, "lan_wan_conflict"
		}
		for i, existing := range rows {
			if i != index && wanConflict(*config, existing.WANConfig) {
				return state, "wan_conflict"
			}
		}
		if index >= 0 && rows[index].WANConfig == *config {
			return state, "wan_unchanged"
		}
		entry := WANChannel{WANConfig: *config, ConfiguredAt: now}
		if index < 0 {
			rows = append(rows, entry)
		} else {
			// A priority or label edit leaves a current lease schedule intact.
			previous := rows[index]
			if previous.Interface == config.Interface && previous.Mode == config.Mode && previous.Enabled && config.Enabled &&
				previous.Address == config.Address && previous.Gateway == config.Gateway {
				entry.ConfiguredAt = previous.ConfiguredAt
			}
			rows[index] = entry
		}
	default:
		return state, "invalid_wan_change"
	}
	return WANState{Revision: view.Revision + 1, Channels: rows}, "applied"
}

func validWAN(config *WANConfig) bool {
	if config == nil || !wanName.MatchString(config.Name) || strings.TrimSpace(config.Name) != config.Name || !slices.Contains(uplinkPorts(), config.Interface) ||
		config.Distance < 1 || config.Distance > 255 {
		return false
	}
	switch config.Mode {
	case "dhcp":
		return config.Address == "" && config.Gateway == ""
	case "static":
		return validStatic(config.Address, config.Gateway)
	}
	return false
}

func validStatic(address, gateway string) bool {
	prefix, ipErr := netip.ParsePrefix(address)
	hop, hopErr := netip.ParseAddr(gateway)
	if ipErr != nil || hopErr != nil || !prefix.Addr().Is4() || !hop.Is4() ||
		prefix.String() != address || hop.String() != gateway || prefix.Bits() < 1 || prefix.Bits() > 31 ||
		prefix.Addr() == hop || !prefix.Contains(hop) {
		return false
	}
	return usableHost(prefix, prefix.Addr()) && usableHost(prefix, hop)
}

func usableHost(prefix netip.Prefix, addr netip.Addr) bool {
	if !addr.IsGlobalUnicast() {
		return false
	}
	if prefix.Bits() == 31 {
		return true
	}
	octets := addr.As4()
	hostMask := ^uint32(0) >> prefix.Bits()
	host := binary.BigEndian.Uint32(octets[:]) & hostMask
	return host != 0 && host != hostMask
}

func wanConflict(a, b WANConfig) bool {
	if a.Name == b.Name || a.Interface == b.Interface {
		return true
	}
	if !a.Enabled || !b.Enabled {
		return false
	}
	if a.Distance == b.Distance {
		return true
	}
	addressA, addressB := a.Address, b.Address
	if a.Mode == "dhcp" {
		addressA, _ = fixtureLease(a.Interface)
	}
	if b.Mode == "dhcp" {
		addressB, _ = fixtureLease(b.Interface)
	}
	first, errA := netip.ParsePrefix(addressA)
	second, errB := netip.ParsePrefix(addressB)
	return errA == nil && errB == nil && (first.Contains(second.Addr()) || second.Contains(first.Addr()))
}
