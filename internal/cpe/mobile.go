package cpe

import (
	"regexp"
	"strings"
	"time"
)

// MobileChangeKind changes one cellular profile or its preferred SIM slot.
const MobileChangeKind = "config.mobile"

var apnLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// MobileSlot contains only non-secret parameters for a fixed physical slot.
type MobileSlot struct {
	Slot         int    `json:"slot"`
	Name         string `json:"name"`
	APN          string `json:"apn"`
	Mode         string `json:"mode"`
	AllowRoaming bool   `json:"allowRoaming"`
	Enabled      bool   `json:"enabled"`
}

// MobileIntent changes one slot or the configured preference at one revision.
type MobileIntent struct {
	ExpectedRevision int64       `json:"expectedRevision"`
	Action           string      `json:"action"`
	Slot             *MobileSlot `json:"slot"`
	PreferredSlot    *int        `json:"preferredSlot"`
}

// Clone detaches the typed value retained in a durable receipt.
func (i MobileIntent) Clone() MobileIntent {
	if i.Slot != nil {
		slot := *i.Slot
		i.Slot = &slot
	}
	if i.PreferredSlot != nil {
		value := *i.PreferredSlot
		i.PreferredSlot = &value
	}
	return i
}

type mobileSlotState struct {
	MobileSlot
	EnabledAt time.Time `json:"enabledAt"`
	SessionAt time.Time `json:"sessionAt"`
}

// MobileState persists the settings and their connection timeline anchors.
type MobileState struct {
	Revision      int64              `json:"revision"`
	PreferredSlot int                `json:"preferredSlot"`
	SelectedAt    time.Time          `json:"selectedAt"`
	Slots         [2]mobileSlotState `json:"slots"`
}

// MobileConfig is the detached device configuration with no cellular identifiers or RF data.
type MobileConfig struct {
	Revision      int64         `json:"revision"`
	ObservedAt    time.Time     `json:"observedAt"`
	Modem         string        `json:"modem"`
	PreferredSlot int           `json:"preferredSlot"`
	Slots         [2]MobileSlot `json:"slots"`
}

// Valid checks the persisted fields needed for safe selection and replay.
func (s MobileState) Valid() bool {
	if s.Revision < 1 || s.Revision > maxSafeRevision || !validMobileSlot(s.PreferredSlot) {
		return false
	}
	for index, slot := range s.Slots {
		if slot.Slot != index+1 || !validConfigLabel(slot.Name, 32) || slot.Mode != "lte" || !validAPN(slot.APN) ||
			slot.Enabled && slot.EnabledAt.IsZero() {
			return false
		}
	}
	return true
}

func (c Catalog) supportsMobile(id string) bool {
	mode := c.variant(id)
	return mode == mobile || mode == mobileFallback
}

func (s MobileState) withDefaults() MobileState {
	if s.Revision != 0 {
		return s
	}
	return MobileState{Revision: 1, PreferredSlot: 1, Slots: [2]mobileSlotState{
		{MobileSlot: MobileSlot{Slot: 1, Name: "Основная SIM", APN: "nms-main", Mode: "lte"}},
		{MobileSlot: MobileSlot{Slot: 2, Name: "Резервная SIM", APN: "nms-backup", Mode: "lte"}},
	}}
}

// MobileConfig reports confirmed settings without performing a network action.
func (c Catalog) MobileConfig(id string, state MobileState, at time.Time) (MobileConfig, bool) {
	if !c.supportsMobile(id) {
		return MobileConfig{}, false
	}
	state = state.withDefaults()
	return MobileConfig{
		Revision: state.Revision, ObservedAt: at, Modem: "lte1", PreferredSlot: state.PreferredSlot,
		Slots: [2]MobileSlot{state.Slots[0].MobileSlot, state.Slots[1].MobileSlot},
	}, true
}

// ApplyMobile changes settings only. Registration and the IP session are observed separately.
func (c Catalog) ApplyMobile(id, scenario string, intent MobileIntent, old MobileState, at time.Time) (MobileState, string) {
	if !c.supportsMobile(id) {
		return old, "device_unsupported"
	}
	if scenario == "refused" {
		return old, "actuator_refused"
	}
	next := old.withDefaults()
	if next.Revision != intent.ExpectedRevision {
		return old, "obsolete_configuration"
	}
	if next.Revision >= maxSafeRevision || !validMobileIntent(intent) {
		return old, "invalid_mobile_change"
	}
	switch intent.Action {
	case "prefer_slot":
		value := *intent.PreferredSlot
		if next.PreferredSlot == value {
			return old, "mobile_unchanged"
		}
		selection := selectMobileSlot(next, c.variant(id) == mobileFallback, at)
		next.PreferredSlot, next.SelectedAt = value, at
		// Editing preference does not retune the modem if its selected SIM stays in use.
		if selection.slot != nil && (selection.slot.Slot == value || !next.Slots[value-1].Enabled) {
			next.SelectedAt = selection.anchor
		}
	case "save_slot":
		slot := *intent.Slot
		target := &next.Slots[slot.Slot-1]
		if target.MobileSlot == slot {
			return old, "mobile_unchanged"
		}
		if target.Enabled != slot.Enabled {
			if slot.Slot == next.PreferredSlot {
				selection := selectMobileSlot(next, c.variant(id) == mobileFallback, at)
				next.SelectedAt = at
				// Turning off the failed preferred slot leaves an active reserve attached.
				if !slot.Enabled && selection.slot != nil && selection.slot.Slot != slot.Slot {
					next.SelectedAt = selection.anchor
				}
			}
			target.EnabledAt = at
		}
		if target.APN != slot.APN || target.AllowRoaming != slot.AllowRoaming || target.Enabled != slot.Enabled {
			target.SessionAt = at
		}
		target.MobileSlot = slot
	}
	next.Revision++
	return next, "applied"
}

func validMobileIntent(i MobileIntent) bool {
	if i.Action == "prefer_slot" {
		return i.Slot == nil && i.PreferredSlot != nil && validMobileSlot(*i.PreferredSlot)
	}
	if i.Action != "save_slot" || i.Slot == nil || i.PreferredSlot != nil {
		return false
	}
	slot := i.Slot
	return validMobileSlot(slot.Slot) && validConfigLabel(slot.Name, 32) && slot.Mode == "lte" && validAPN(slot.APN)
}

func validMobileSlot(slot int) bool { return slot == 1 || slot == 2 }

func validAPN(value string) bool {
	if len(value) == 0 || len(value) > 100 {
		return false
	}
	for _, part := range strings.Split(value, ".") {
		if !apnLabel.MatchString(part) {
			return false
		}
	}
	return true
}
