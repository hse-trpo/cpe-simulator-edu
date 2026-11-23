package main

import (
	"encoding/json"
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
