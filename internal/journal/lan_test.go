package journal

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/protocol"
)

func TestConflictingLANAndWANCommandsShareTheDurableJournal(t *testing.T) {
	const device = "cd6e2fc7-4e16-46e7-8632-055c465bdf82"
	catalog, err := cpe.ReadCatalog(strings.NewReader("nms-sim-profiles/1\n" + device + "\twired\n"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "commands.json")
	store, err := Open(path, catalog)
	if err != nil {
		t.Fatal(err)
	}
	lan := protocol.Request{Version: protocol.ConfigVersion, DeviceID: device, DispatchID: "local",
		Kind: cpe.LANChangeKind, Scenario: "success", Payload: json.RawMessage(`{
		"expectedRevision":1,"action":"save_lan","config":{"interface":"lan-service","address":"192.0.2.1/24","pool":null}}`)}
	wan := protocol.Request{Version: protocol.ConfigVersion, DeviceID: device, DispatchID: "upstream",
		Kind: cpe.WANChangeKind, Scenario: "success", Payload: json.RawMessage(`{
		"expectedRevision":1,"action":"save_channel","key":"","channel":{"name":"WAN","interface":"wan1","mode":"dhcp","address":"","gateway":"","distance":1,"enabled":true}}`)}
	type result struct {
		reply  protocol.Reply
		status Status
	}
	ready := make(chan struct{})
	outcomes := make(chan result, 2)
	for _, command := range []protocol.Request{lan, wan} {
		go func() {
			<-ready
			reply, status := store.Execute(command)
			outcomes <- result{reply, status}
		}()
	}
	close(ready)
	winner := ""
	for range 2 {
		result := <-outcomes
		if result.status != Confirmed {
			t.Fatalf("no durable receipt for the competing command: %+v", result)
		}
		if result.reply.Outcome == "succeeded" {
			if winner != "" {
				t.Fatalf("both conflicting configurations were applied: %s and %s", winner, result.reply.DispatchID)
			}
			winner = result.reply.DispatchID
		} else if result.reply.Result.Code != "lan_wan_conflict" {
			t.Fatalf("wrong reason for the losing command: %+v", result.reply)
		}
	}
	if winner == "" {
		t.Fatal("expected exactly one applied configuration")
	}
	reopened, err := Open(path, catalog)
	if err != nil {
		t.Fatal(err)
	}
	receipt, status := reopened.Lookup(winner)
	if status != Confirmed || receipt.Outcome != "succeeded" {
		t.Fatalf("winning receipt did not survive restart: %+v (%v)", receipt, status)
	}
	snapshot, supported, available := reopened.LAN(device)
	if !supported || !available || (snapshot.Config != nil) != (winner == lan.DispatchID) {
		t.Fatalf("durable LAN configuration and winning receipt disagree: %+v (%s)", snapshot, winner)
	}
}
