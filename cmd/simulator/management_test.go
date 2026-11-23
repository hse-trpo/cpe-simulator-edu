package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestManagementJournalSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "commands.json")
	store, err := openCommandStore(path)
	if err != nil {
		t.Fatal(err)
	}
	cmd := managementRequest{Version: managementVersion, DeviceID: "10000000-0000-4000-8000-000000000001",
		DispatchID: "10000000-aaaa-4000-8000-000000000001", Kind: "config.ntp", Scenario: "apply_no_response",
		Payload: json.RawMessage(`{"revision":2,"ntp":{"enabled":true,"servers":["time.example.invalid"]}}`)}
	first, status := store.execute(cmd)
	if status != 200 || first.Outcome != "succeeded" || first.Result.State.NTPRevision != 2 {
		t.Fatalf("%d %#v", status, first)
	}
	restored, err := openCommandStore(path)
	if err != nil {
		t.Fatal(err)
	}
	second, status := restored.execute(cmd)
	if status != 200 || second.Result.State.StateRevision != 1 || second.Result.State.NTPRevision != 2 {
		t.Fatalf("%d %#v", status, second)
	}
	cmd.Payload = json.RawMessage(`{"revision":1,"ntp":{"enabled":false,"servers":[]}}`)
	if _, status = restored.execute(cmd); status != 409 {
		t.Fatalf("modified replay status %d", status)
	}
	cmd.DispatchID = "10000000-aaaa-4000-8000-000000000002"
	second, status = restored.execute(cmd)
	if status != 200 || second.Result.Code != "obsolete_configuration" {
		t.Fatalf("%d %#v", status, second)
	}
}

func TestCommandReceiptWaitsForDirectorySync(t *testing.T) {
	path := filepath.Join(t.TempDir(), "commands.json")
	store, err := openCommandStore(path)
	if err != nil {
		t.Fatal(err)
	}
	cmd := managementRequest{Version: managementVersion, DeviceID: "10000000-0000-4000-8000-000000000001",
		DispatchID: "10000000-aaaa-4000-8000-000000000001", Kind: "device.reboot", Scenario: "success",
		Payload: json.RawMessage("{}")}
	store.syncDirectory = func(string) error { return errors.New("test directory sync failure") }
	for attempt := 0; attempt < 2; attempt++ {
		if _, status := store.execute(cmd); status != http.StatusServiceUnavailable {
			t.Fatalf("attempt %d returned %d", attempt, status)
		}
	}
	const testToken = "fixture"
	req := httptest.NewRequest(http.MethodGet, "/commands/v2/results/"+cmd.DispatchID, nil)
	req.SetPathValue("id", cmd.DispatchID)
	req.Header.Set("Authorization", "Bearer "+testToken)
	recorder := httptest.NewRecorder()
	store.lookup(testToken)(recorder, req)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfirmed lookup returned %d", recorder.Code)
	}

	store.syncDirectory = syncCommandDirectory
	reply, status := store.execute(cmd)
	if status != http.StatusOK || reply.Result.State == nil || reply.Result.State.RebootCount != 1 {
		t.Fatalf("replay after sync returned %d %#v", status, reply)
	}
	restored, err := openCommandStore(path)
	if err != nil {
		t.Fatal(err)
	}
	reply, status = restored.execute(cmd)
	if status != http.StatusOK || reply.Result.State == nil || reply.Result.State.RebootCount != 1 {
		t.Fatalf("replay after restart returned %d %#v", status, reply)
	}
}

func TestCommandWriteFailureBeforeRenameAllowsRetry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	store, err := openCommandStore(filepath.Join(dir, "commands.json"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := managementRequest{Version: managementVersion, DeviceID: "10000000-0000-4000-8000-000000000001",
		DispatchID: "10000000-aaaa-4000-8000-000000000001", Kind: "device.reboot", Scenario: "success",
		Payload: json.RawMessage("{}")}
	if _, status := store.execute(cmd); status != http.StatusServiceUnavailable || len(store.Journal) != 0 || len(store.State) != 0 {
		t.Fatalf("failed write returned %d and left state or receipt", status)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	reply, status := store.execute(cmd)
	if status != http.StatusOK || reply.Result.State == nil || reply.Result.State.RebootCount != 1 {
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
			if _, err := openCommandStore(path); err == nil {
				t.Fatal("incomplete state was accepted")
			}
		})
	}
}
