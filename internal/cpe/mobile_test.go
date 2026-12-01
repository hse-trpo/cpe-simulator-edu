package cpe

import (
	"strings"
	"testing"
	"time"
)

func TestLTERegistrationDoesNotProveADataSession(t *testing.T) {
	catalog := Catalog{devices: map[string]variant{configuredID: mobile}}
	at := time.Unix(700, 0).UTC()
	view, _ := catalog.MobileConfig(configuredID, MobileState{}, at)
	if view.Revision != 1 || view.PreferredSlot != 1 || view.Slots[0].Enabled || view.Slots[1].Enabled {
		t.Fatalf("unexpected default settings: %+v", view)
	}
	second := view.Slots[1]
	second.Enabled = true
	config, code := catalog.ApplyMobile(configuredID, "success", MobileIntent{1, "save_slot", &second, nil}, MobileState{}, at)
	if code != "applied" {
		t.Fatal(code)
	}
	expect := func(at time.Time, registration, data string) MobileStatus {
		t.Helper()
		status, ok := catalog.MobileStatus(configuredID, config, at)
		if !ok || status.SelectedSlot == nil || *status.SelectedSlot != 2 || status.PreferredSlot != 1 ||
			status.Registration.State != registration || status.Uplink.State != data {
			t.Fatalf("unexpected registration/data state at %s: %+v", at, status)
		}
		return status
	}
	expect(at, "searching", "unavailable")
	registeredAt := at.Add(mobileRegistrationDelay)
	initial := expect(registeredAt, "registered", "roaming_blocked")
	if initial.Registration.Network != "visited" || initial.Uplink.Address != nil {
		t.Fatalf("roaming denial was treated as either failed registration or an IP session: %+v", initial)
	}

	second.AllowRoaming = true
	changingAt := at.Add(15 * time.Second)
	config, code = catalog.ApplyMobile(configuredID, "success", MobileIntent{2, "save_slot", &second, nil}, config, changingAt)
	if code != "applied" {
		t.Fatal(code)
	}
	waiting := expect(changingAt, "registered", "waiting")
	ready := expect(changingAt.Add(mobileSessionDelay), "registered", "ready")
	if !waiting.Registration.Since.Equal(registeredAt) || !ready.Registration.Since.Equal(registeredAt) ||
		waiting.Uplink.Address != nil || ready.Uplink.Address == nil {
		t.Fatalf("data change incorrectly restarted registration: %+v / %+v", waiting, ready)
	}

	second.APN = "another.example"
	config, code = catalog.ApplyMobile(configuredID, "success", MobileIntent{3, "save_slot", &second, nil}, config, changingAt)
	if code != "applied" {
		t.Fatal(code)
	}
	refused := expect(at.Add(90*time.Second), "registered", "apn_refused")
	if !refused.Registration.Since.Equal(registeredAt) || refused.Uplink.Address != nil || len(refused.Samples) != mobileSampleCount ||
		refused.Samples[len(refused.Samples)-1].RSRPDBm == nil || refused.Samples[len(refused.Samples)-2].RSRPDBm != nil {
		t.Fatalf("APN refusal or missing signal data incorrectly observed: %+v", refused)
	}
}

func TestLTEFallsBackOnlyAfterConfirmedRegistrationDenial(t *testing.T) {
	at := time.Unix(800, 0).UTC()
	catalog := Catalog{devices: map[string]variant{configuredID: mobileFallback}}
	initial := (MobileState{}).withDefaults()
	first, second := initial.Slots[0].MobileSlot, initial.Slots[1].MobileSlot
	first.Enabled, second.Enabled, second.AllowRoaming = true, true, true
	config, _ := catalog.ApplyMobile(configuredID, "success", MobileIntent{1, "save_slot", &first, nil}, MobileState{}, at)
	config, code := catalog.ApplyMobile(configuredID, "success", MobileIntent{2, "save_slot", &second, nil}, config, at)
	if code != "applied" {
		t.Fatal(code)
	}
	starting, _ := catalog.MobileStatus(configuredID, config, at)
	fallback, _ := catalog.MobileStatus(configuredID, config, at.Add(mobileRegistrationDelay))
	op, _ := catalog.MobileStatus(configuredID, config, at.Add(2*mobileRegistrationDelay+mobileSessionDelay))
	if *starting.SelectedSlot != 1 || starting.Registration.State != "searching" || *fallback.SelectedSlot != 2 || fallback.Registration.State != "searching" ||
		*op.SelectedSlot != 2 || op.SelectionReason != "registration_denied" || op.Registration.State != "registered" || op.Uplink.State != "ready" ||
		op.PreferredSlot != 1 || op.Revision != config.Revision {
		t.Fatalf("fallback was early, incomplete or changed settings: %+v / %+v / %+v", starting, fallback, op)
	}
	second.Enabled = false
	config, code = catalog.ApplyMobile(configuredID, "success", MobileIntent{3, "save_slot", &second, nil}, config, at)
	without, _ := catalog.MobileStatus(configuredID, config, at.Add(3*time.Second))
	if code != "applied" || without.Registration.State != "denied" || *without.SelectedSlot != 1 || without.Uplink.Address != nil {
		t.Fatalf("missing fallback concealed the failed registration: %+v", without)
	}
}

func TestLTERejectsUnsupportedModeAndUnboundedAPN(t *testing.T) {
	catalog := Catalog{devices: map[string]variant{configuredID: mobile}}
	input := MobileSlot{Slot: 1, Name: "CPE test", APN: "nms-main", Mode: "5g", Enabled: true}
	for _, modified := range []MobileSlot{
		input, {Slot: 1, Name: "CPE test", APN: "UPPER.TEST", Mode: "lte"},
		{Slot: 1, Name: "CPE test", APN: strings.Repeat("x", 64), Mode: "lte"},
	} {
		intent := MobileIntent{1, "save_slot", &modified, nil}
		state, code := catalog.ApplyMobile(configuredID, "success", intent, MobileState{}, time.Now())
		if code != "invalid_mobile_change" || state.Revision != 0 {
			t.Fatalf("invalid configuration committed: %+v %s", state, code)
		}
	}
}

func TestLTEPreservesTheCurrentAttachmentWhenTheSelectedSlotStaysTheSame(t *testing.T) {
	at := time.Unix(900, 0).UTC()
	catalog := Catalog{devices: map[string]variant{configuredID: mobileFallback}}
	initial := (MobileState{}).withDefaults()
	first, second := initial.Slots[0].MobileSlot, initial.Slots[1].MobileSlot
	first.Enabled, second.Enabled, second.AllowRoaming = true, true, true
	state, _ := catalog.ApplyMobile(configuredID, "success", MobileIntent{1, "save_slot", &first, nil}, MobileState{}, at)
	state, _ = catalog.ApplyMobile(configuredID, "success", MobileIntent{2, "save_slot", &second, nil}, state, at)
	observedAt := at.Add(15 * time.Second)
	before, _ := catalog.MobileStatus(configuredID, state, observedAt)
	if before.Uplink.State != "ready" || len(before.Samples) < 2 {
		t.Fatalf("the reserve must be attached and have history: %+v", before)
	}
	secondSlot := 2
	first.Enabled = false
	for _, intent := range []MobileIntent{
		{3, "prefer_slot", nil, &secondSlot},
		{3, "save_slot", &first, nil},
	} {
		next, code := catalog.ApplyMobile(configuredID, "success", intent, state, observedAt)
		after, ok := catalog.MobileStatus(configuredID, next, observedAt)
		if code != "applied" || !ok || after.Revision != 4 || after.SelectedSlot == nil || *after.SelectedSlot != 2 ||
			after.Uplink.State != "ready" || !after.Registration.Since.Equal(*before.Registration.Since) ||
			len(after.Samples) != len(before.Samples) || !after.Samples[0].At.Equal(before.Samples[0].At) {
			t.Fatalf("reconfiguration detached an unchanged slot: %+v %s", after, code)
		}
	}
}
