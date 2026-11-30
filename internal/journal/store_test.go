package journal

import (
	"encoding/json"
	"errors"
	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/protocol"
	"os"
	"path/filepath"
	"testing"
)

func TestManagementJournalSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "commands.json")
	store, err := Open(path, cpe.Catalog{})
	if err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Request{Version: protocol.Version, DeviceID: "10000000-0000-4000-8000-000000000001",
		DispatchID: "10000000-aaaa-4000-8000-000000000001", Kind: "config.ntp", Scenario: "apply_no_response",
		Payload: json.RawMessage(`{"revision":2,"ntp":{"enabled":true,"servers":["time.example.invalid"]}}`)}
	first, status := store.Execute(cmd)
	if status != Confirmed || first.Outcome != "succeeded" || first.Result.State.NTPRevision != 2 {
		t.Fatalf("%d %#v", status, first)
	}
	restored, err := Open(path, cpe.Catalog{})
	if err != nil {
		t.Fatal(err)
	}
	second, status := restored.Execute(cmd)
	if status != Confirmed || second.Result.State.StateRevision != 1 || second.Result.State.NTPRevision != 2 {
		t.Fatalf("%d %#v", status, second)
	}
	cmd.Payload = json.RawMessage(`{"revision":1,"ntp":{"enabled":false,"servers":[]}}`)
	if _, status = restored.Execute(cmd); status != Conflict {
		t.Fatalf("modified replay status %d", status)
	}
	cmd.DispatchID = "10000000-aaaa-4000-8000-000000000002"
	second, status = restored.Execute(cmd)
	if status != Confirmed || second.Result.Code != "obsolete_configuration" {
		t.Fatalf("%d %#v", status, second)
	}
}

func TestCommandReceiptWaitsForDirectorySync(t *testing.T) {
	path := filepath.Join(t.TempDir(), "commands.json")
	store, err := Open(path, cpe.Catalog{})
	if err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Request{Version: protocol.Version, DeviceID: "10000000-0000-4000-8000-000000000001",
		DispatchID: "10000000-aaaa-4000-8000-000000000001", Kind: "device.reboot", Scenario: "success",
		Payload: json.RawMessage("{}")}
	store.syncDirectory = func(string) error { return errors.New("test directory sync failure") }
	for attempt := 0; attempt < 2; attempt++ {
		if _, status := store.Execute(cmd); status != Unavailable {
			t.Fatalf("attempt %d returned %d", attempt, status)
		}
	}
	if _, status := store.Lookup(cmd.DispatchID); status != Unavailable {
		t.Fatalf("unconfirmed lookup returned %d", status)
	}
	if logs, available := store.RecentLogs(cmd.DeviceID); available || len(logs) != 0 {
		t.Fatal("unconfirmed device log was published")
	}

	store.syncDirectory = syncCommandDirectory
	reply, status := store.Execute(cmd)
	if status != Confirmed || reply.Result.State == nil || reply.Result.State.RebootCount != 1 {
		t.Fatalf("replay after sync returned %d %#v", status, reply)
	}
	restored, err := Open(path, cpe.Catalog{})
	if err != nil {
		t.Fatal(err)
	}
	reply, status = restored.Execute(cmd)
	if status != Confirmed || reply.Result.State == nil || reply.Result.State.RebootCount != 1 {
		t.Fatalf("replay after restart returned %d %#v", status, reply)
	}
	logs, available := restored.RecentLogs(cmd.DeviceID)
	if !available || len(logs) != 1 || logs[0].Topic != "system" || logs[0].Code != "applied" || logs[0].OccurredAt.IsZero() {
		t.Fatalf("restored log = %+v, available = %t", logs, available)
	}
}

func TestCommandWriteFailureBeforeRenameAllowsRetry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	store, err := Open(filepath.Join(dir, "commands.json"), cpe.Catalog{})
	if err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Request{Version: protocol.Version, DeviceID: "10000000-0000-4000-8000-000000000001",
		DispatchID: "10000000-aaaa-4000-8000-000000000001", Kind: "device.reboot", Scenario: "success",
		Payload: json.RawMessage("{}")}
	if _, status := store.Execute(cmd); status != Unavailable || len(store.data.Journal) != 0 || len(store.data.State) != 0 {
		t.Fatalf("failed write returned %d and left state or receipt", status)
	}
	if logs, available := store.RecentLogs(cmd.DeviceID); !available || len(logs) != 0 {
		t.Fatalf("failed write left log: %+v, available = %t", logs, available)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	reply, status := store.Execute(cmd)
	if status != Confirmed || reply.Result.State == nil || reply.Result.State.RebootCount != 1 {
		t.Fatalf("retry returned %d %#v", status, reply)
	}
}

func TestCommandStoreRejectsIncompleteJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "commands.json")
	for _, raw := range []string{"null", "{}", `{"state":{}}`, `{"journal":{}}`, `{"state":null,"journal":{}}`} {
		t.Run(raw, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(path, cpe.Catalog{}); err == nil {
				t.Fatal("incomplete state was accepted")
			}
		})
	}
}

func TestRepliesDoNotExposeStoredState(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "commands.json"), cpe.Catalog{})
	if err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Request{Version: protocol.Version, DeviceID: "10000000-0000-4000-8000-000000000001",
		DispatchID: "10000000-aaaa-4000-8000-000000000001", Kind: "config.ntp", Scenario: "success",
		Payload: json.RawMessage(`{"revision":1,"ntp":{"enabled":true,"servers":["time.example.invalid"]}}`)}
	reply, status := store.Execute(cmd)
	if status != Confirmed {
		t.Fatal(status)
	}
	reply.Result.State.NTP.Servers[0] = "caller.example.invalid"
	first, status := store.Lookup(cmd.DispatchID)
	if status != Confirmed || first.Result.State.NTP.Servers[0] != "time.example.invalid" {
		t.Fatal("execute result changed the stored receipt")
	}
	first.Result.State.StateRevision = 100
	first.Result.State.NTP.Servers[0] = "second.example.invalid"
	again, status := store.Lookup(cmd.DispatchID)
	if status != Confirmed || again.Result.State.StateRevision != 1 || again.Result.State.NTP.Servers[0] != "time.example.invalid" {
		t.Fatal("lookup result changed the stored receipt")
	}
	cmd.DispatchID = "10000000-aaaa-4000-8000-000000000002"
	cmd.Kind, cmd.Payload = "device.reboot", json.RawMessage("{}")
	reboot, status := store.Execute(cmd)
	if status != Confirmed || reboot.Result.State.NTP.Servers[0] != "time.example.invalid" || reboot.Result.State.StateRevision != 2 {
		t.Fatal("a subsequent command consumed caller-modified state")
	}
}
