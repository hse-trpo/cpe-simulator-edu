package cpe

import (
	"cmp"
	"net/netip"
	"slices"
	"time"
)

// VPNChangeKind changes one declared WireGuard slot.
const VPNChangeKind = "config.vpn"

const (
	vpnNetwork      = "10.232.0.0/16"
	vpnMinPrefix    = 24
	vpnMinMTU       = 1280
	vpnMaxMTU       = 1420
	vpnHistoryLimit = 16
)

// VPNEndpoint is an exact provisioned synthetic peer destination.
type VPNEndpoint struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// VPNSlot describes an immutable interface and its prepared device-side peer.
type VPNSlot struct {
	ID        string         `json:"id"`
	Identity  string         `json:"identity"`
	Endpoints [2]VPNEndpoint `json:"endpoints"`
}

func vpnSlots() []VPNSlot {
	return []VPNSlot{
		{"wg-site-1", "preprovisioned", [2]VPNEndpoint{{"203.0.113.20", 51820}, {"203.0.113.21", 51820}}},
		{"wg-site-2", "preprovisioned", [2]VPNEndpoint{{"203.0.113.30", 51820}, {"203.0.113.31", 51820}}},
	}
}

func vpnSlot(id string) (VPNSlot, bool) {
	for _, slot := range vpnSlots() {
		if slot.ID == id {
			return slot, true
		}
	}
	return VPNSlot{}, false
}

// VPNProfile holds the non-secret configuration of a point-to-point slot.
type VPNProfile struct {
	Name     string      `json:"name"`
	Protocol string      `json:"protocol"`
	Endpoint VPNEndpoint `json:"endpoint"`
	Network  string      `json:"network"`
	MTU      int         `json:"mtu"`
	Enabled  bool        `json:"enabled"`
}

func (p VPNProfile) valid(slot VPNSlot) bool {
	return validConfigLabel(p.Name, 64) && p.Protocol == "wireguard" && slices.Contains(slot.Endpoints[:], p.Endpoint) &&
		vpnPrefix(p.Network).IsValid() && p.MTU >= vpnMinMTU && p.MTU <= vpnMaxMTU
}

func (p VPNProfile) sameConnection(other VPNProfile) bool {
	return p.Protocol == other.Protocol && p.Endpoint == other.Endpoint && p.Network == other.Network &&
		p.MTU == other.MTU && p.Enabled == other.Enabled
}

func vpnPrefix(text string) netip.Prefix {
	prefix, err := netip.ParsePrefix(text)
	approved := netip.MustParsePrefix(vpnNetwork)
	if err != nil || prefix.Bits() < vpnMinPrefix || prefix.Masked() != prefix ||
		!approved.Contains(prefix.Addr()) || prefix.String() != text {
		return netip.Prefix{}
	}
	return prefix
}

// VPNIntent saves or removes a profile at a shared confirmed configuration revision.
type VPNIntent struct {
	ExpectedRevision int64       `json:"expectedRevision"`
	Action           string      `json:"action"`
	SlotID           string      `json:"slotId"`
	Profile          *VPNProfile `json:"profile"`
}

// Clone keeps a stored command independent from the caller.
func (v VPNIntent) Clone() VPNIntent {
	if v.Profile != nil {
		p := *v.Profile
		v.Profile = &p
	}
	return v
}

// Valid permits only a complete profile or an explicit removal for a declared slot.
func (v VPNIntent) Valid() bool {
	slot, found := vpnSlot(v.SlotID)
	if !found || v.ExpectedRevision < 1 || v.ExpectedRevision >= maxSafeRevision {
		return false
	}
	switch v.Action {
	case "save_profile":
		return v.Profile != nil && v.Profile.valid(slot)
	case "delete_profile":
		return v.Profile == nil
	}
	return false
}

// VPNRun is the current profile and the immutable activation of its network settings.
type VPNRun struct {
	SlotID      string    `json:"slotId"`
	RunID       int64     `json:"runId"`
	ActivatedAt time.Time `json:"activatedAt"`
	VPNProfile
}

// VPNState stores current profiles and the most recent closed runs.
type VPNState struct {
	Revision  int64        `json:"revision"`
	ChangedAt time.Time    `json:"changedAt"`
	Profiles  []VPNRun     `json:"profiles"`
	History   []VPNClosure `json:"history"`
}

func vpnUTC(at time.Time) bool {
	_, offset := at.Zone()
	return !at.IsZero() && offset == 0
}

// Valid rejects corrupted slots, duplicate generation IDs and inconsistent history.
func (s VPNState) Valid() bool {
	if s.Revision < 2 || s.Revision > maxSafeRevision || !vpnUTC(s.ChangedAt) ||
		s.Profiles == nil || len(s.Profiles) > len(vpnSlots()) || s.History == nil || len(s.History) > vpnHistoryLimit {
		return false
	}
	seen := make(map[int64]bool, len(s.Profiles)+len(s.History))
	previous := ""
	for _, p := range s.Profiles {
		slot, found := vpnSlot(p.SlotID)
		if !found || p.SlotID <= previous || p.RunID < 2 || p.RunID > s.Revision || seen[p.RunID] ||
			!vpnUTC(p.ActivatedAt) || p.ActivatedAt.After(s.ChangedAt) || !p.VPNProfile.valid(slot) {
			return false
		}
		previous = p.SlotID
		seen[p.RunID] = true
	}
	if len(s.Profiles) == 2 && vpnPrefix(s.Profiles[0].Network).Overlaps(vpnPrefix(s.Profiles[1].Network)) {
		return false
	}
	var last time.Time
	for _, item := range s.History {
		if item.RunID >= s.Revision || seen[item.RunID] || item.ClosedAt.Before(last) ||
			item.ClosedAt.After(s.ChangedAt) || !item.valid() {
			return false
		}
		last, seen[item.RunID] = item.ClosedAt, true
	}
	return true
}

// VPNSnapshot exposes exactly the declared slots and confirmed non-secret profiles.
type VPNSnapshot struct {
	Revision      int64      `json:"revision"`
	ObservedAt    time.Time  `json:"observedAt"`
	NetworkPrefix string     `json:"networkPrefix"`
	MinPrefix     int        `json:"minPrefix"`
	MinMTU        int        `json:"minMtu"`
	MaxMTU        int        `json:"maxMtu"`
	Slots         []VPNSlot  `json:"slots"`
	Profiles      []VPNRun   `json:"profiles"`
	ChangedAt     *time.Time `json:"changedAt"`
}

// VPNConfiguration reads declared slots on a modeled CPE with wired egress.
func (c Catalog) VPNConfiguration(id string, state VPNState, at time.Time) (VPNSnapshot, bool) {
	if c.variant(id) != filtering {
		return VPNSnapshot{}, false
	}
	view := VPNSnapshot{
		Revision: max(1, state.Revision), ObservedAt: at, NetworkPrefix: vpnNetwork,
		MinPrefix: vpnMinPrefix, MinMTU: vpnMinMTU, MaxMTU: vpnMaxMTU,
		Slots: vpnSlots(), Profiles: append([]VPNRun{}, state.Profiles...),
	}
	if state.Revision > 1 {
		view.ChangedAt = &state.ChangedAt
	}
	return view, true
}

// ApplyVPN commits one slot configuration. An edit confined to the label keeps the network run.
func (c Catalog) ApplyVPN(id, scenario string, v VPNIntent, old VPNState, at time.Time) (VPNState, string) {
	if c.variant(id) != filtering {
		return old, "device_unsupported"
	}
	if !v.Valid() {
		return old, "vpn_invalid"
	}
	if max(1, old.Revision) != v.ExpectedRevision {
		return old, "obsolete_configuration"
	}
	if scenario == "refused" {
		return old, "actuator_refused"
	}
	if at.Before(old.ChangedAt) {
		return old, "vpn_clock_regressed"
	}
	next := VPNState{v.ExpectedRevision + 1, at.UTC(), append([]VPNRun{}, old.Profiles...), append([]VPNClosure{}, old.History...)}
	index := slices.IndexFunc(next.Profiles, func(run VPNRun) bool { return run.SlotID == v.SlotID })
	if index < 0 && v.Profile == nil {
		return old, "vpn_profile_missing"
	}
	if v.Profile != nil {
		network := vpnPrefix(v.Profile.Network)
		for _, other := range next.Profiles {
			if other.SlotID != v.SlotID && network.Overlaps(vpnPrefix(other.Network)) {
				return old, "vpn_network_overlap"
			}
		}
	}
	if index >= 0 {
		prior := next.Profiles[index]
		if v.Profile != nil && prior.VPNProfile == *v.Profile {
			return old, "vpn_profile_unchanged"
		}
		if v.Profile != nil && prior.VPNProfile.sameConnection(*v.Profile) {
			next.Profiles[index].Name = v.Profile.Name
			return next, "applied"
		}
		reason := "updated"
		if v.Profile == nil {
			reason = "deleted"
		}
		next.History = append(next.History, closeVPNRun(prior, next.ChangedAt, reason))
		if len(next.History) > vpnHistoryLimit {
			next.History = append([]VPNClosure{}, next.History[len(next.History)-vpnHistoryLimit:]...)
		}
		next.Profiles = slices.Delete(next.Profiles, index, index+1)
	}
	if v.Profile != nil {
		next.Profiles = append(next.Profiles, VPNRun{v.SlotID, next.Revision, next.ChangedAt, *v.Profile})
		slices.SortFunc(next.Profiles, func(a, b VPNRun) int { return cmp.Compare(a.SlotID, b.SlotID) })
	}
	return next, "applied"
}
