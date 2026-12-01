package journal

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/protocol"
)

func TestSNMPProfileAndCollectorHaveSeparateEvidence(t *testing.T) {
	const device = "10000000-0000-4000-8000-000000000077"
	catalog, err := cpe.ReadCatalog(strings.NewReader("nms-sim-profiles/1\n" + device + "\tfiltering\n"))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "commands.json")
	store, err := Open(file, catalog)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	store.snmpClock = func() time.Time { return now }
	profile, supported, ready := store.SNMPProfile(device)
	if !supported || !ready || profile.Revision != 1 || profile.Settings.Enabled || profile.CollectorID != "model-monitor" {
		t.Fatalf("unexpected initial profile %#v", profile)
	}
	change := func(dispatch string, rev uint64, enabled bool, interval int, scenario string) (protocol.Request, protocol.Reply) {
		t.Helper()
		intent := cpe.SNMPIntent{ExpectedRevision: rev, ProfileID: profile.ProfileID,
			Settings: cpe.SNMPSettings{Label: profile.Settings.Label, Enabled: enabled, IntervalSeconds: interval}}
		body, err := json.Marshal(intent)
		if err != nil {
			t.Fatal(err)
		}
		command := protocol.Request{Version: protocol.ConfigVersion, Kind: cpe.SNMPChangeKind, Scenario: scenario,
			DispatchID: dispatch, DeviceID: device, Payload: body}
		reply, status := store.Execute(command)
		if status != Confirmed {
			t.Fatalf("write %s: %v", dispatch, status)
		}
		return command, reply
	}
	poll := func(dispatch string, rev uint64, interval int, scenario string) (protocol.Request, protocol.Reply) {
		t.Helper()
		body, err := json.Marshal(cpe.SNMPPollIntent{ExpectedRevision: rev, IntervalSeconds: interval})
		if err != nil {
			t.Fatal(err)
		}
		command := protocol.Request{Version: protocol.DiagnosticVersion, Kind: cpe.SNMPPollKind, Scenario: scenario,
			DispatchID: dispatch, DeviceID: device, Payload: body}
		reply, status := store.Execute(command)
		if status != Confirmed {
			t.Fatalf("poll %s: %v", dispatch, status)
		}
		return command, reply
	}
	if _, got := poll("disabled", 1, 30, "success"); got.Result.Code != "snmp_disabled" {
		t.Fatalf("disabled agent allowed a read: %#v", got)
	}
	invalid := protocol.Request{Version: protocol.ConfigVersion, Kind: cpe.SNMPChangeKind, Scenario: "success",
		DispatchID: "invalid-label", DeviceID: device,
		Payload: json.RawMessage(`{"expectedRevision":1,"profileId":"monitoring-v3","settings":{"label":"\ufeffhidden","enabled":true,"intervalSeconds":5}}`)}
	if _, status := store.Execute(invalid); status != InvalidRequest {
		t.Fatalf("label with byte order mark was accepted: %v", status)
	}
	config, wrote := change("enable", 1, true, 5, "apply_no_response")
	if wrote.Outcome != "succeeded" || wrote.Result.SNMP == nil || wrote.Result.SNMP.Revision != 2 || wrote.Result.SNMPPoll != nil {
		t.Fatalf("enable was not an exact config receipt: %#v", wrote)
	}
	if fetched, _, _ := store.SNMPObservation(device); fetched.Poll != nil || !fetched.Enabled || fetched.Revision != 2 {
		t.Fatalf("settings masqueraded as a poll: %#v", fetched)
	}
	first, sampled := poll("first", 2, 5, "apply_no_response")
	if sampled.Result.SNMPPoll == nil || sampled.Result.SNMPPoll.AgentIdentity == nil ||
		*sampled.Result.SNMPPoll.AgentIdentity != "edu/"+device || sampled.Result.SNMPPoll.ObservedAt != now {
		t.Fatalf("explicit poll did not confirm the sample: %#v", sampled)
	}
	if _, got := poll("early", 2, 5, "success"); got.Result.Code != "snmp_poll_throttled" {
		t.Fatalf("interval failed to throttle: %#v", got)
	}
	store, err = Open(file, catalog)
	if err != nil {
		t.Fatal(err)
	}
	store.snmpClock = func() time.Time { return now }
	for _, expected := range []struct {
		command protocol.Request
		reply   protocol.Reply
	}{{config, wrote}, {first, sampled}} {
		got, status := store.Lookup(expected.command.DispatchID)
		if status != Confirmed || !reflect.DeepEqual(got, expected.reply) {
			t.Fatalf("receipt changed on restart: %#v", got)
		}
	}
	now = now.Add(5 * time.Second)
	if _, got := poll("missed", 2, 5, "refused"); got.Result.SNMPPoll == nil ||
		got.Result.SNMPPoll.Outcome != "no_answer" || got.Result.SNMPPoll.AgentIdentity != nil {
		t.Fatalf("no response was not separated from answered: %#v", got)
	}
	if _, got := change("stale", 1, true, 60, "success"); got.Result.Code != "obsolete_configuration" {
		t.Fatalf("stale settings overwrote active state: %#v", got)
	}
	if _, got := change("extend", 2, true, 30, "success"); got.Result.SNMP.Revision != 3 {
		t.Fatalf("failed to install the new interval: %#v", got)
	}
	if fetched, _, _ := store.SNMPObservation(device); fetched.Poll != nil || fetched.Revision != 3 {
		t.Fatalf("previous result was promoted to the active revision: %#v", fetched)
	}
	if _, got := poll("previous-revision", 2, 5, "success"); got.Result.Code != "obsolete_configuration" {
		t.Fatalf("old poll settings were accepted: %#v", got)
	}
	_, _ = poll("new-revision", 3, 30, "success")
	now = now.Add(5 * time.Second)
	if _, got := poll("still-early", 3, 30, "success"); got.Result.Code != "snmp_poll_throttled" {
		t.Fatalf("new interval did not change behavior: %#v", got)
	}
}
