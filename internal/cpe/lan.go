package cpe

import (
	"net/netip"
	"strings"
	"time"
)

// LANChangeKind configures the isolated local address and optional DHCP server.
const LANChangeKind = "config.lan"

const lanServicePort = "lan-service"
const localClientDelay = 2 * time.Second

var reservedLANRanges = [...]struct{ first, last netip.Addr }{
	{netip.AddrFrom4([4]byte{127, 0, 0, 0}), netip.AddrFrom4([4]byte{127, 255, 255, 255})},
	{netip.AddrFrom4([4]byte{169, 254, 0, 0}), netip.AddrFrom4([4]byte{169, 254, 255, 255})},
	{netip.AddrFrom4([4]byte{224, 0, 0, 0}), netip.AddrFrom4([4]byte{255, 255, 255, 255})},
}

// LANPool describes the range and settings advertised to local clients.
type LANPool struct {
	Name         string `json:"name"`
	Network      string `json:"network"`
	FirstAddress string `json:"firstAddress"`
	LastAddress  string `json:"lastAddress"`
	Gateway      string `json:"gateway"`
	LeaseMinutes int    `json:"leaseMinutes"`
	Enabled      bool   `json:"enabled"`
}

// LANConfig binds one IPv4 interface address and an optional DHCP pool.
type LANConfig struct {
	Interface string   `json:"interface"`
	Address   string   `json:"address"`
	Pool      *LANPool `json:"pool"`
}

// LANIntent writes or clears one configuration at the expected device revision.
type LANIntent struct {
	ExpectedRevision int64      `json:"expectedRevision"`
	Action           string     `json:"action"`
	Config           *LANConfig `json:"config"`
}

// Clone detaches the nested data required to replay a durable receipt.
func (i LANIntent) Clone() LANIntent {
	i.Config = i.Config.clone()
	return i
}

// LANState records the configuration and the restartable synthetic client clock.
type LANState struct {
	Revision     int64      `json:"revision"`
	Config       *LANConfig `json:"config"`
	ConfiguredAt time.Time  `json:"configuredAt"`
}

// LANLease is the last observed allocation for a synthetic local client.
type LANLease struct {
	Client    string    `json:"client"`
	Address   string    `json:"address"`
	IssuedAt  time.Time `json:"issuedAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	Active    bool      `json:"active"`
}

// LANSnapshot separates the configured interface from the lease observation.
type LANSnapshot struct {
	Revision   int64      `json:"revision"`
	Interface  string     `json:"interface"`
	ObservedAt time.Time  `json:"observedAt"`
	Config     *LANConfig `json:"config"`
	Leases     []LANLease `json:"leases"`
}

// LAN returns observations for the dedicated LAN data port.
func (c Catalog) LAN(id string, state LANState, at time.Time) (LANSnapshot, bool) {
	if c.variant(id) != wired {
		return LANSnapshot{}, false
	}
	revision := max(1, state.Revision)
	snapshot := LANSnapshot{Revision: revision, Interface: lanServicePort, ObservedAt: at,
		Config: state.Config.clone(), Leases: []LANLease{}}
	if lease, observed := state.localLease(at); observed {
		snapshot.Leases = append(snapshot.Leases, lease)
	}
	return snapshot, true
}

func (s LANState) localLease(at time.Time) (LANLease, bool) {
	if s.Config == nil || s.Config.Pool == nil || !s.Config.Pool.Enabled || s.ConfiguredAt.IsZero() {
		return LANLease{}, false
	}
	issued := s.ConfiguredAt.Add(localClientDelay)
	if at.Before(issued) {
		return LANLease{}, false
	}
	expiry := issued.Add(time.Duration(s.Config.Pool.LeaseMinutes) * time.Minute)
	return LANLease{Client: "sim-local-client-1", Address: s.Config.Pool.FirstAddress,
		IssuedAt: issued, ExpiresAt: expiry, Active: at.Before(expiry)}, true
}

func (c *LANConfig) clone() *LANConfig {
	if c == nil {
		return nil
	}
	copy := *c
	if c.Pool != nil {
		pool := *c.Pool
		copy.Pool = &pool
	}
	return &copy
}

// ApplyLAN validates the current WAN state and active leases before making a change.
func (c Catalog) ApplyLAN(id, scenario string, intent LANIntent, state LANState, wan WANState, now time.Time) (LANState, string) {
	if c.variant(id) != wired {
		return state, "device_unsupported"
	}
	if scenario == "refused" {
		return state, "actuator_refused"
	}
	revision := max(1, state.Revision)
	if intent.ExpectedRevision != revision {
		return state, "obsolete_configuration"
	}
	if revision >= maxSafeRevision || !intent.valid() {
		return state, "invalid_lan_change"
	}
	if equalLAN(state.Config, intent.Config, true) {
		return state, "lan_unchanged"
	}
	sameNetwork := equalLAN(state.Config, intent.Config, false)
	if lease, observed := state.localLease(now); observed && lease.Active && !sameNetwork {
		return state, "lan_active_lease"
	}
	if intent.Config != nil {
		for _, channel := range wan.Channels {
			if lanWANConflict(intent.Config.Address, channel.WANConfig) {
				return state, "lan_wan_conflict"
			}
		}
	}
	configured := now
	if sameNetwork {
		configured = state.ConfiguredAt
	}
	return LANState{Revision: revision + 1, Config: intent.Config.clone(), ConfiguredAt: configured}, "applied"
}

func equalLAN(a, b *LANConfig, includeName bool) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if a.Interface != b.Interface || a.Address != b.Address {
		return false
	}
	if a.Pool == nil || b.Pool == nil {
		return a.Pool == nil && b.Pool == nil
	}
	left, right := *a.Pool, *b.Pool
	if !includeName {
		left.Name, right.Name = "", ""
	}
	return left == right
}

func (i LANIntent) valid() bool {
	switch i.Action {
	case "clear_lan":
		return i.Config == nil
	case "save_lan":
		return validLAN(i.Config)
	}
	return false
}

func validLAN(config *LANConfig) bool {
	if config == nil || config.Interface != lanServicePort {
		return false
	}
	prefix, err := netip.ParsePrefix(config.Address)
	if err != nil || !prefix.Addr().Is4() || prefix.String() != config.Address ||
		prefix.Bits() < 1 || prefix.Bits() > 30 || !usableHost(prefix, prefix.Addr()) || !assignableLANRange(prefix.Addr(), prefix.Addr()) {
		return false
	}
	pool := config.Pool
	if pool == nil {
		return true
	}
	if !wanName.MatchString(pool.Name) || strings.TrimSpace(pool.Name) != pool.Name || pool.Network != prefix.Masked().String() ||
		pool.Gateway != prefix.Addr().String() || pool.LeaseMinutes < 1 || pool.LeaseMinutes > 10080 {
		return false
	}
	first, ok := lanPoolAddress(prefix, pool.FirstAddress)
	last, endOK := lanPoolAddress(prefix, pool.LastAddress)
	return ok && endOK && first.Compare(last) <= 0 && assignableLANRange(first, last) &&
		(prefix.Addr().Compare(first) < 0 || prefix.Addr().Compare(last) > 0)
}

func assignableLANRange(first, last netip.Addr) bool {
	for _, reserved := range reservedLANRanges {
		if first.Compare(reserved.last) <= 0 && last.Compare(reserved.first) >= 0 {
			return false
		}
	}
	return true
}

func lanPoolAddress(prefix netip.Prefix, raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(raw)
	return addr, err == nil && addr.String() == raw && prefix.Contains(addr) && usableHost(prefix, addr)
}

func lanWANConflict(lanAddress string, channel WANConfig) bool {
	if lanAddress == "" || !channel.Enabled {
		return false
	}
	uplink := channel.Address
	if channel.Mode == "dhcp" {
		uplink, _ = fixtureLease(channel.Interface)
	}
	a, aErr := netip.ParsePrefix(lanAddress)
	b, bErr := netip.ParsePrefix(uplink)
	return aErr == nil && bErr == nil && a.Overlaps(b)
}
