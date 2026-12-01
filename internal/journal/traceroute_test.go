package journal

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/protocol"
)

func TestTracerouteKeepsExactDurableEvidenceWithoutChangingDevice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "commands.json")
	catalog := cpe.Catalog{}
	store, err := Open(path, catalog)
	if err != nil {
		t.Fatal(err)
	}
	command := protocol.Request{Version: protocol.DiagnosticVersion, Kind: cpe.TracerouteKind, Scenario: "apply_no_response",
		DispatchID: "10000000-aaaa-4000-8000-000000000001", DeviceID: "10000000-0000-4000-8000-000000000001",
		Payload: json.RawMessage(`{"destinationId":"service-edge","destination":"203.0.113.10","maxHops":6,"timeoutPerHopMs":25}`)}
	reply, status := store.Execute(command)
	if status != Confirmed || reply.Outcome != "succeeded" || reply.Result.Trace == nil || reply.Result.State != nil {
		t.Fatalf("unexpected trace reply %v %#v", status, reply)
	}
	got := reply.Result.Trace
	if got.Completion != "reached" || len(got.Hops) != 4 || got.Hops[1].Status != "no_reply" ||
		got.Hops[2].Status != "no_reply" || got.Hops[3].Status != "destination" || *got.Hops[3].Address != "203.0.113.10" {
		t.Fatalf("unexpected trace %#v", got)
	}
	want := reply.Clone()
	*got.Hops[0].Address = "192.0.2.99"
	*got.Hops[0].RTTMillis = 100
	got.Hops[0].Status = "no_reply"
	cached, status := store.Lookup(command.DispatchID)
	if status != Confirmed || !reflect.DeepEqual(cached, want) || len(store.data.State) != 0 {
		t.Fatalf("stored evidence was changed %#v", cached)
	}
	reopened, err := Open(path, catalog)
	if err != nil {
		t.Fatal(err)
	}
	replayed, status := reopened.Execute(command)
	if status != Confirmed || !reflect.DeepEqual(replayed, want) || len(reopened.data.Journal) != 1 || len(reopened.data.State) != 0 {
		t.Fatalf("traceroute replay did not use the exact receipt %#v", replayed)
	}
	command.Payload = json.RawMessage(`{"destinationId":"service-edge","destination":"203.0.113.10","maxHops":2,"timeoutPerHopMs":25}`)
	if _, status = reopened.Execute(command); status != Conflict {
		t.Fatalf("modified replay status %d", status)
	}
}
