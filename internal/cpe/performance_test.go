package cpe

import (
	"strings"
	"testing"
	"time"
)

func TestPerformanceUsesCommittedClassAndKeepsPassiveState(t *testing.T) {
	const target = "10000000-0000-4000-8000-000000000075"
	const noWAN = "10000000-0000-4000-8000-000000000076"
	catalog, err := ReadCatalog(strings.NewReader("nms-sim-profiles/1\n" + target + "\tfiltering\n" + noWAN + "\tfiltering-no-wan\n"))
	if err != nil {
		t.Fatal(err)
	}
	intent := PerformanceIntent{"model-receiver", "203.0.113.11", "wan1", 400, 4}
	now := time.Date(2026, 12, 1, 0, 0, 0, 917000000, time.UTC)
	if got, code := catalog.MeasurePerformance(noWAN, "success", intent, QoSState{}, now); got != nil || code != "device_unsupported" {
		t.Fatalf("unsupported target returned %#v, %s", got, code)
	}
	base, code := catalog.MeasurePerformance(target, "success", intent, QoSState{}, now)
	if code != "performance_completed" || base.LimitMbps != 40 || base.ClassID != nil || base.QoSRevision != 1 {
		t.Fatalf("fallback returned %#v, %s", base, code)
	}
	old := QoSState{Revision: 2, Classes: []QoSRow{{ID: 1, QoSClass: QoSClass{Name: "Default", DSCP: 0, Limit: 1, Priority: 8, Enabled: true}}}}
	limited, code := catalog.MeasurePerformance(target, "success", intent, old, now)
	if code != "performance_completed" || limited.LimitMbps != 1 || *limited.ClassID != 1 || limited.QoSRevision != 2 ||
		!limited.CapturedAt.Equal(now) || len(limited.Samples) != 4 {
		t.Fatalf("limited data returned %#v, %s", limited, code)
	}
	for i, sample := range limited.Samples {
		if sample.EndMs != 100*(i+1) || sample.OfferedBytes != 50000 || sample.ReceivedBytes != 12500 ||
			base.Samples[i].ReceivedBytes != 50000 || old.Classes[0].Limit != 1 {
			t.Fatalf("unexpected interval %d: %+v", i, sample)
		}
	}
	copy := limited.Clone()
	*copy.ClassID = 9
	copy.Samples[0].ReceivedBytes = 0
	if *limited.ClassID != 1 || limited.Samples[0].ReceivedBytes != 12500 {
		t.Fatal("returned measurement aliases durable evidence")
	}
}
