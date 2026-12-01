package cpe

import (
	"testing"
	"time"
)

func qosFixtureState() QoSSnapshot {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	return QoSSnapshot{Revision: 3, ObservedAt: start.Add(12 * time.Second), ActivatedAt: &start, Interface: "wan1",
		Capacity: qosCapacityMbps, Classes: []QoSRow{
			{1, QoSClass{"Voice", 46, 5, 20, 1, true}},
			{2, QoSClass{"Data", 26, 10, 30, 2, true}},
		}}
}

func TestQoSGuaranteesOverflowAndRecovery(t *testing.T) {
	view := qosFixtureState()
	model := ObserveQoS(view)
	want := []QoSCounter{
		{1, 0, 3750, 2500, 994, 256},
		{2, 0, 3750, 2500, 994, 256},
		{0, 0, 1000, 0, 744, 256},
	}
	if len(model.Samples) != 12 || !model.WindowStart.Equal(*view.ActivatedAt) {
		t.Fatalf("full window not retained across exact boundary: %+v", model)
	}
	for i, counter := range model.Samples[0].Counters {
		if counter != want[i] {
			t.Fatalf("initial counter %d = %+v, want %+v", i, counter, want[i])
		}
	}
	for i, sample := range model.Samples {
		total := 0
		for j, c := range sample.Counters {
			if i > 0 && c.QueueStart != model.Samples[i-1].Counters[j].QueueEnd {
				t.Fatalf("tick %d resets the queue: %+v", i, c)
			}
			if c.QueueStart+c.Incoming != c.Sent+c.Dropped+c.QueueEnd || c.QueueEnd > qosBufferPackets {
				t.Fatalf("packet accounting at tick %d: %+v", i, c)
			}
			total += c.Sent
		}
		if total > 5000 || !sample.EndedAt.Equal(model.WindowStart.Add(time.Duration(i+1)*time.Second)) {
			t.Fatalf("invalid aggregate or geometry: %+v", sample)
		}
	}
	for _, counter := range model.Samples[5].Counters {
		if counter.Sent != 0 || counter.Dropped != 0 {
			t.Fatalf("quiet tick lost real zero: %+v", counter)
		}
	}
	view.Classes[0].Priority = 2
	view.Classes[1].Priority = 1
	first := ObserveQoS(view).Samples[0].Counters
	if first[0].ClassID != 2 || first[0].Sent != 3750 || first[1].Sent != 1250 {
		t.Fatalf("priority does not control surplus: %+v", first)
	}
	view.Classes[0].Priority = 1
	if actual := ObserveQoS(view).Samples[0].Counters[0]; actual != want[0] {
		t.Fatalf("equal priority did not use ID order: %+v", actual)
	}
	view.Classes[1].Enabled = false
	first = ObserveQoS(view).Samples[0].Counters
	if len(first) != 2 || first[1].ClassID != 0 || first[1].Incoming != 4750 || first[1].Sent != 2500 {
		t.Fatalf("disabled DSCP did not use the fallback: %+v", first)
	}
}

func TestQoSWindowAndStableClassIdentity(t *testing.T) {
	view := qosFixtureState()
	start := *view.ActivatedAt
	catalog := Catalog{devices: map[string]variant{configuredID: filtering}}
	first := QoSIntent{1, "save_class", 0, &view.Classes[0].QoSClass}
	state, id, code := catalog.ApplyQoS(configuredID, "success", first, QoSState{}, start.Add(time.Millisecond))
	if id != 1 || code != "applied" || !state.Valid() || !state.ActivatedAt.Equal(start.Add(time.Second)) {
		t.Fatalf("first confirmation: %+v %d %q", state, id, code)
	}
	if _, _, code = catalog.ApplyQoS(configuredID, "success", first, state, start); code != "obsolete_configuration" {
		t.Fatal(code)
	}
	disabled := *first.Class
	disabled.Enabled = false
	if _, _, code = catalog.ApplyQoS(configuredID, "success", QoSIntent{2, "save_class", 0, &disabled}, state, start); code != "qos_dscp_conflict" {
		t.Fatal(code)
	}
	budget := QoSClass{"Reservation", 0, 40, 40, 1, true}
	if _, _, code = catalog.ApplyQoS(configuredID, "success", QoSIntent{2, "save_class", 0, &budget}, state, start); code != "qos_guarantee_exceeds_capacity" {
		t.Fatal(code)
	}
	state, _, _ = catalog.ApplyQoS(configuredID, "success", QoSIntent{2, "delete_class", 1, nil}, state, start)
	state, id, code = catalog.ApplyQoS(configuredID, "success", QoSIntent{3, "save_class", 0, &disabled}, state, start)
	if !state.Valid() || id != 2 || code != "applied" {
		t.Fatalf("next class after removal: %+v %d %q", state, id, code)
	}
	view.ObservedAt = start.Add(-time.Millisecond)
	if model := ObserveQoS(view); model.WindowStart != nil || len(model.Samples) != 0 {
		t.Fatalf("retroactive observation: %+v", model)
	}
	view.ObservedAt = start.Add(15 * time.Second)
	model := ObserveQoS(view)
	if len(model.Samples) != 3 || !model.WindowStart.Equal(start.Add(12*time.Second)) || model.Samples[0].Counters[0].QueueStart != 0 {
		t.Fatalf("expected partial model after reset: %+v", model)
	}
}

func BenchmarkQoSObservation(b *testing.B) {
	view := qosFixtureState()
	for i := 3; i <= 8; i++ {
		view.Classes = append(view.Classes, QoSRow{int64(i), QoSClass{"Other", i, 0, 40, 8, true}})
	}
	b.ReportAllocs()
	for b.Loop() {
		ObserveQoS(view)
	}
}
