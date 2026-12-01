package cpe

import "time"

const (
	mobileRegistrationDelay = time.Second
	mobileSessionDelay      = time.Second
	mobileSamplePeriod      = 10 * time.Second
	mobileSampleCount       = 6
)

// MobileRegistration separates RF registration from a data session.
type MobileRegistration struct {
	State    string     `json:"state"`
	Network  string     `json:"network"`
	Operator *string    `json:"operator"`
	Since    *time.Time `json:"since"`
}

// MobileUplink reports a confirmed data session or its known reason for absence.
type MobileUplink struct {
	State   string  `json:"state"`
	Address *string `json:"address"`
}

// MobileSignal is a timestamped RF fixture reading with separately nullable values.
type MobileSignal struct {
	At      time.Time `json:"at"`
	RSRPDBm *int      `json:"rsrpDbm"`
	SINRDB  *int      `json:"sinrDb"`
}

// MobileStatus observes slot selection, registration and data state on one device clock.
type MobileStatus struct {
	Revision        int64              `json:"revision"`
	ObservedAt      time.Time          `json:"observedAt"`
	RecheckAt       *time.Time         `json:"recheckAt"`
	Modem           string             `json:"modem"`
	PreferredSlot   int                `json:"preferredSlot"`
	SelectedSlot    *int               `json:"selectedSlot"`
	SelectionReason string             `json:"selectionReason"`
	Registration    MobileRegistration `json:"registration"`
	Uplink          MobileUplink       `json:"uplink"`
	Samples         []MobileSignal     `json:"samples"`
}

// MobileStatus reads the modeled device state and never contacts a carrier.
func (c Catalog) MobileStatus(id string, state MobileState, at time.Time) (MobileStatus, bool) {
	if !c.supportsMobile(id) {
		return MobileStatus{}, false
	}
	state = state.withDefaults()
	if !state.Valid() {
		return MobileStatus{}, false
	}
	view := MobileStatus{
		Revision: state.Revision, ObservedAt: at, Modem: "lte1", PreferredSlot: state.PreferredSlot,
		SelectionReason: "no_enabled_slot", Registration: MobileRegistration{State: "disabled", Network: "none"},
		Uplink: MobileUplink{State: "unavailable"}, Samples: []MobileSignal{},
	}
	selection := selectMobileSlot(state, c.variant(id) == mobileFallback, at)
	view.SelectionReason = selection.reason
	if selection.slot == nil {
		return view, true
	}
	view.SelectedSlot = &selection.slot.Slot
	if selection.denied {
		view.Registration.State = "denied"
		return view, true
	}
	registerAt := selection.anchor.Add(mobileRegistrationDelay)
	if at.Before(registerAt) {
		view.Registration.State = "searching"
		view.recheck(registerAt)
		return view, true
	}
	view.observeRegistered(*selection.slot, registerAt, at)
	return view, true
}

type mobileSelection struct {
	slot   *mobileSlotState
	anchor time.Time
	reason string
	denied bool
}

func selectMobileSlot(state MobileState, homeDenied bool, at time.Time) mobileSelection {
	preferred := &state.Slots[state.PreferredSlot-1]
	backup := &state.Slots[2-state.PreferredSlot]
	selected := preferred
	reason := "preferred"
	if !preferred.Enabled {
		if !backup.Enabled {
			return mobileSelection{reason: "no_enabled_slot"}
		}
		selected, reason = backup, "preferred_disabled"
	}
	anchor := later(state.SelectedAt, selected.EnabledAt)
	if homeDenied && selected.Slot == 1 {
		denialAt := anchor.Add(mobileRegistrationDelay)
		if !at.Before(denialAt) {
			if selected == preferred && backup.Enabled {
				return mobileSelection{slot: backup, reason: "registration_denied", anchor: later(denialAt, backup.EnabledAt)}
			}
			return mobileSelection{slot: selected, reason: reason, anchor: anchor, denied: true}
		}
	}
	return mobileSelection{slot: selected, reason: reason, anchor: anchor}
}

func (v *MobileStatus) observeRegistered(slot mobileSlotState, registeredAt, at time.Time) {
	operator, network, apn, address := "Сеть NMS", "home", "nms-main", "192.0.2.72/32"
	if slot.Slot == 2 {
		operator, network, apn, address = "Гостевая сеть NMS", "visited", "nms-backup", "198.51.100.72/32"
	}
	v.Registration = MobileRegistration{State: "registered", Network: network, Operator: &operator, Since: &registeredAt}
	v.Samples = mobileSamples(slot.Slot, registeredAt, at)
	switch {
	case network == "visited" && !slot.AllowRoaming:
		v.Uplink.State = "roaming_blocked"
	case slot.APN != apn:
		v.Uplink.State = "apn_refused"
	default:
		readyAt := later(registeredAt, slot.SessionAt).Add(mobileSessionDelay)
		if at.Before(readyAt) {
			v.Uplink.State = "waiting"
			v.recheck(readyAt)
			return
		}
		v.Uplink = MobileUplink{State: "ready", Address: &address}
	}
}

func (v *MobileStatus) recheck(at time.Time) {
	if v.RecheckAt == nil || at.Before(*v.RecheckAt) {
		v.RecheckAt = &at
	}
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func mobileSamples(slot int, anchor, at time.Time) []MobileSignal {
	latest := int64(at.Sub(anchor) / mobileSamplePeriod)
	samples := make([]MobileSignal, 0, mobileSampleCount)
	for index := max(0, latest-mobileSampleCount+1); index <= latest; index++ {
		sample := MobileSignal{At: anchor.Add(time.Duration(index) * mobileSamplePeriod)}
		// Keep a missing measurement explicit instead of interpolating across a radio gap.
		if index%4 != 3 {
			rsrp := -89 - 9*(slot-1) - int(index%5)
			sinr := 18 - 8*(slot-1) - int(index%3)
			sample.RSRPDBm, sample.SINRDB = &rsrp, &sinr
		}
		samples = append(samples, sample)
	}
	return samples
}
