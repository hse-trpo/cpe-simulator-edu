package journal

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/protocol"
)

func TestWiFiRadioAndAPUseTheSameDurableRevision(t *testing.T) {
	const device = "cd6e2fc7-4e16-46e7-8632-055c465bdf82"
	catalog, err := cpe.ReadCatalog(strings.NewReader("nms-sim-profiles/1\n" + device + "\twifi-ap\n"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "commands.json")
	store, err := Open(path, catalog)
	if err != nil {
		t.Fatal(err)
	}
	radio := protocol.Request{Version: protocol.ConfigVersion, DeviceID: device, DispatchID: "radio",
		Kind: cpe.WiFiChangeKind, Scenario: "success",
		Payload: json.RawMessage(`{"expectedRevision":1,"action":"set_radio","radio":{"channel":44,"widthMHz":40,"enabled":true},"ap":null}`)}
	ap := protocol.Request{Version: protocol.ConfigVersion, DeviceID: device, DispatchID: "guest",
		Kind: cpe.WiFiChangeKind, Scenario: "success",
		Payload: json.RawMessage(`{"expectedRevision":1,"action":"set_ap","radio":null,"ap":{"id":"guest","ssid":"Guest","security":"wpa2-wpa3","enabled":true}}`)}
	start := make(chan struct{})
	done := make(chan protocol.Reply, 2)
	for _, command := range []protocol.Request{radio, ap} {
		go func() {
			<-start
			reply, _ := store.Execute(command)
			done <- reply
		}()
	}
	close(start)
	var winner protocol.Reply
	refusals := 0
	for range 2 {
		reply := <-done
		switch reply.Result.Code {
		case "applied":
			winner = reply
		case "obsolete_configuration":
			refusals++
		default:
			t.Fatalf("unexpected result for competing command: %+v", reply)
		}
	}
	if refusals != 1 || winner.Outcome != "succeeded" || winner.Result.WiFi == nil || winner.Result.WiFi.Revision != 2 {
		t.Fatalf("exactly one intent must advance revision 1: %+v, refusals %d", winner, refusals)
	}
	reopened, err := Open(path, catalog)
	if err != nil {
		t.Fatal(err)
	}
	reply, status := reopened.Lookup(winner.DispatchID)
	snapshot, supported, ready := reopened.WiFi(device)
	if status != Confirmed || reply.Result.WiFi == nil || reply.Result.WiFi.Revision != 2 ||
		!supported || !ready || snapshot.Revision != 2 || snapshot.APs[1].Enabled != (winner.DispatchID == "guest") ||
		(snapshot.Radio.Channel == 44) != (winner.DispatchID == "radio") {
		t.Fatalf("winning durable receipt does not match configuration: %+v %+v", reply, snapshot)
	}
}
