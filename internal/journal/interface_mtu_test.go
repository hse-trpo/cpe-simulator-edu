package journal

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/protocol"
)

const interfaceDevice = "10000000-0000-4000-8000-000000000001"

func interfaceCommand(id string, revision int64, mtu int) protocol.Request {
	return protocol.Request{Version: protocol.InterfaceVersion, DeviceID: interfaceDevice,
		DispatchID: id, Kind: "config.interface_mtu", Scenario: "success",
		Payload: json.RawMessage(fmt.Sprintf(`{"interfaceId":"lan1","expectedRevision":%d,"mtu":%d}`, revision, mtu))}
}

func TestInterfaceCASReopensWithItsReceiptAndIndependentLegacyState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "commands.json")
	old := `{"state":{"` + interfaceDevice + `":{"stateRevision":3,"ntpRevision":2}},"journal":{}}`
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path, cpe.Catalog{})
	if err != nil {
		t.Fatal(err)
	}
	initial, ready := store.Interfaces(interfaceDevice)
	if !ready || len(initial) != 1 || initial[0].Revision != 1 || initial[0].MTU != 1500 {
		t.Fatalf("unexpected initial snapshot: %v %v", initial, ready)
	}

	left, right := interfaceCommand("first", 1, 1480), interfaceCommand("second", 1, 1472)
	results := make(chan protocol.Reply, 2)
	for _, request := range []protocol.Request{left, right} {
		go func() {
			reply, _ := store.Execute(request)
			results <- reply
		}()
	}
	var accepted protocol.Reply
	outcomes := map[string]int{}
	for range 2 {
		reply := <-results
		outcomes[reply.Result.Code]++
		if reply.Outcome == "succeeded" {
			accepted = reply
		}
	}
	receipt := accepted.Result.Interface
	if outcomes["applied"] != 1 || outcomes["obsolete_configuration"] != 1 ||
		receipt == nil || receipt.Revision != 2 || receipt.ExpectedRevision != 1 {
		t.Fatalf("CAS outcomes %v, receipt %+v", outcomes, receipt)
	}
	wantMTU := receipt.MTU
	receipt.MTU = 99
	restored, err := Open(path, cpe.Catalog{})
	if err != nil {
		t.Fatal(err)
	}
	oldReceipt, status := restored.Lookup(accepted.DispatchID)
	if status != Confirmed || oldReceipt.Result.Interface == nil || oldReceipt.Result.Interface.MTU != wantMTU ||
		oldReceipt.Result.State != nil || restored.data.State[interfaceDevice].StateRevision != 3 {
		t.Fatalf("lost receipt or changed legacy state: %+v", oldReceipt)
	}
	later := interfaceCommand("third", 2, 1450)
	if reply, status := restored.Execute(later); status != Confirmed || reply.Outcome != "succeeded" {
		t.Fatalf("next change returned %d %+v", status, reply)
	}
	if replay, status := restored.Lookup(accepted.DispatchID); status != Confirmed || replay.Result.Interface.Revision != 2 {
		t.Fatalf("original receipt changed: %d %+v", status, replay)
	}
	if snapshot, ready := restored.Interfaces(interfaceDevice); !ready || snapshot[0].Revision != 3 || snapshot[0].MTU != 1450 {
		t.Fatalf("old receipt overrode current state: %v", snapshot)
	}
}

func TestInterfaceReadWithholdsUnconfirmedWrite(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "commands.json"), cpe.Catalog{})
	if err != nil {
		t.Fatal(err)
	}
	command := interfaceCommand("first", 1, 1480)
	store.syncDirectory = func(string) error { return errors.New("fixture sync failure") }
	if _, status := store.Execute(command); status != Unavailable {
		t.Fatal("expected unconfirmed write")
	}
	if _, available := store.Interfaces(interfaceDevice); available {
		t.Fatal("an unconfirmed interface state was published")
	}
	store.syncDirectory = syncCommandDirectory
	if _, status := store.Lookup(command.DispatchID); status != Confirmed {
		t.Fatal("receipt did not become visible after confirmation")
	}
	if current, available := store.Interfaces(interfaceDevice); !available || current[0].MTU != 1480 {
		t.Fatalf("confirmed state not visible: %v", current)
	}
}

func TestConfiguredInterfaceReopensWithStateAndHistoricalReceipt(t *testing.T) {
	const device = "9a400000-0000-4000-8000-000000000033"
	catalog, err := cpe.ReadCatalog(strings.NewReader("nms-sim-profiles/1\n" + device + "\tethernet\n"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "commands.json")
	store, err := Open(path, catalog)
	if err != nil {
		t.Fatal(err)
	}
	operation := interfaceCommand("configured", 1, 1420)
	operation.DeviceID = device
	if reply, status := store.Execute(operation); status != Confirmed || reply.Outcome != "succeeded" {
		t.Fatalf("configured command status=%v outcome=%q", status, reply.Outcome)
	}
	reopened, err := Open(path, catalog)
	if err != nil {
		t.Fatal(err)
	}
	if current, ready := reopened.Interfaces(device); !ready || len(current) != 1 || current[0].MTU != 1420 || current[0].Revision != 2 {
		t.Fatalf("configured interface did not persist: %+v", current)
	}
	removed, err := Open(path, cpe.Catalog{})
	if err != nil {
		t.Fatal(err)
	}
	if reply, status := removed.Execute(operation); status != Confirmed || reply.Outcome != "succeeded" {
		t.Fatalf("historical exact receipt was lost: %v %+v", status, reply)
	}
	conflicting := interfaceCommand(operation.DispatchID, 1, 1450)
	conflicting.DeviceID = device
	if _, status := removed.Execute(conflicting); status != Conflict {
		t.Fatal("a different payload reused a historical dispatch")
	}
}
