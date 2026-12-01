package journal

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/protocol"
)

func TestPeriodicInformSurvivesRestartWithoutReplaying(t *testing.T) {
	const device = "10000000-0000-4000-8000-000000000086"
	catalog, err := cpe.ReadCatalog(strings.NewReader("nms-sim-profiles/1\n" + device + "\tfiltering\n"))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "commands.json")
	store, err := Open(file, catalog)
	if err != nil {
		t.Fatal(err)
	}
	if _, supported, ready := store.TR069Profile(device); !supported || ready {
		t.Fatal("configured model must report source unavailable without the ACS")
	}
	now := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	nowFunc := func() time.Time { return now }
	store.EnableTR069()
	store.SetTR069Clock(nowFunc)
	change := func(dispatch string, rev int64, enabled bool) {
		t.Helper()
		intent := cpe.TR069Intent{ExpectedRevision: rev, ProfileID: cpe.TR069ProfileID, ACSID: cpe.TR069ACSID,
			Settings: cpe.TR069Settings{Enabled: enabled, IntervalSeconds: 60, Label: "QA Inform"}}
		payload, err := json.Marshal(intent)
		if err != nil {
			t.Fatal(err)
		}
		command := protocol.Request{Version: protocol.ConfigVersion, Kind: cpe.TR069ChangeKind, Scenario: "success",
			DispatchID: dispatch, DeviceID: device, Payload: payload}
		for range 2 {
			reply, status := store.Execute(command)
			if status != Confirmed || reply.Outcome != "succeeded" || reply.Result.TR069 == nil || reply.Result.TR069.Revision != rev+1 {
				t.Fatalf("configuration receipt: %v, %#v", status, reply)
			}
		}
	}
	due := func(want int) []cpe.TR069Inform {
		t.Helper()
		got, err := store.DueTR069()
		if err != nil || len(got) != want {
			t.Fatalf("due=%d want %d, error %v", len(got), want, err)
		}
		return got
	}
	read := func() cpe.TR069Observation {
		t.Helper()
		value, supported, ready := store.TR069Observation(device)
		if !supported || !ready {
			t.Fatal("configured source unavailable")
		}
		return value
	}
	due(0)
	change("20000000-0000-4000-8000-000000000001", 1, true)
	start := now
	now = now.Add(59 * time.Second)
	if value := read(); value.Attempt != nil || value.NextAt == nil || !value.NextAt.Equal(start.Add(time.Minute)) {
		t.Fatalf("reading must not change the schedule: %#v", value)
	}
	due(0)
	now = start.Add(3*time.Minute + 5*time.Second)
	first := due(1)[0]
	if !first.DueAt.Equal(start.Add(3 * time.Minute)) {
		t.Fatalf("missed slots should collapse to the latest slot: %v", first.DueAt)
	}
	due(0)
	store, err = Open(file, catalog)
	if err != nil {
		t.Fatal(err)
	}
	store.EnableTR069()
	store.SetTR069Clock(nowFunc)
	due(0)
	wrong := first
	wrong.ACSID = "unbound"
	if err := store.FinishTR069(cpe.TR069Reply{Inform: wrong, Outcome: "answered"}); err != nil {
		t.Fatal(err)
	}
	if read().Attempt.Outcome != "sent" {
		t.Fatal("an unrelated reply confirmed the reservation")
	}
	now = now.Add(3 * time.Second)
	due(0)
	if read().Attempt.Outcome != "no_answer" {
		t.Fatal("expired reservation must remain unconfirmed after restart")
	}
	now = start.Add(4 * time.Minute)
	second := due(1)[0]
	if err := store.FinishTR069(cpe.TR069Reply{Inform: second, Outcome: "answered"}); err != nil {
		t.Fatal(err)
	}
	if read().Attempt.Outcome != "answered" {
		t.Fatal("matched answer did not confirm Inform")
	}
	now = now.Add(-time.Minute)
	due(0)
	change("20000000-0000-4000-8000-000000000002", 2, false)
	if err := store.FinishTR069(cpe.TR069Reply{Inform: second, Outcome: "refused"}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Minute)
	due(0)
	if value := read(); value.Revision != 3 || value.NextAt != nil || value.Attempt != nil {
		t.Fatalf("disabled profile accepted an old answer: %#v", value)
	}
}
