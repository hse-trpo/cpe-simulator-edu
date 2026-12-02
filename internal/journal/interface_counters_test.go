package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/protocol"
)

func TestInterfaceCounterEpochDurability(t *testing.T) {
	const device = "10000000-0000-4000-8000-000000000001"
	path := filepath.Join(t.TempDir(), "commands.json")
	open := func() *Store {
		t.Helper()
		s, err := Open(path, cpe.Catalog{})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	reboot := func(id, scenario string) protocol.Request {
		return protocol.Request{Version: protocol.Version, DispatchID: id, DeviceID: device, Kind: "device.reboot",
			Scenario: scenario, Payload: json.RawMessage("{}")}
	}
	legacy := reboot("10000000-aaaa-4000-8000-000000000001", "success")
	s := open()
	previous, status := s.Execute(legacy)
	if status != Confirmed || previous.Result.State.RebootCount != 1 {
		t.Fatal("legacy reboot was not recorded")
	}
	priorBytes, _ := json.Marshal(previous)

	now := time.Date(2026, 12, 2, 9, 0, 0, 123456000, time.UTC)
	s = open()
	s.interfaceCounterClock = func() time.Time { return now }
	if err := s.EnableInterfaceCounters(); err != nil {
		t.Fatal(err)
	}
	stored := func() []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	read := func() cpe.InterfaceCounters {
		t.Helper()
		view, ready := s.InterfaceCounters(device)
		if !ready || view == nil || len(view.Ports) != 1 {
			t.Fatal("counters unavailable")
		}
		return view.Ports[0]
	}
	baseline := read()
	sameFile := stored()
	replay, status := s.Execute(legacy)
	replayBytes, _ := json.Marshal(replay)
	if baseline.EpochReason != cpe.CounterBaseline || baseline.RXBytes != "0" ||
		status != Confirmed || !bytes.Equal(priorBytes, replayBytes) || read() != baseline || !bytes.Equal(sameFile, stored()) {
		t.Fatal("legacy receipt or durable baseline changed")
	}

	now = now.Add(11*time.Second + 100*time.Millisecond)
	active := read()
	if active.RXBytes != "70400" || active.RXPackets != "110" || active.RXErrors != "1" ||
		active.TXBytes != "42240" || active.TXPackets != "66" || active.TXErrors != "1" {
		t.Fatalf("unexpected completed seconds: %+v", active)
	}
	now = now.Add(800 * time.Millisecond)
	if active != read() || !bytes.Equal(sameFile, stored()) {
		t.Fatal("same tick read changed the modeled counters or journal")
	}
	now = now.Add(-time.Millisecond)
	if _, ready := s.InterfaceCounters(device); ready {
		t.Fatal("known backwards clock step was not withheld")
	}
	now = now.Add(time.Second)

	next := reboot("10000000-aaaa-4000-8000-000000000002", "apply_no_response")
	s.path = filepath.Join(filepath.Dir(path), "missing", "commands.json")
	if _, status := s.Execute(next); status != Unavailable || read().EpochID != baseline.EpochID {
		t.Fatal("pre-rename failure changed the epoch")
	}
	s.path = path
	s.syncDirectory = func(string) error { return errors.New("injected sync failure") }
	if _, status := s.Execute(next); status != Unavailable {
		t.Fatal("pending directory sync confirmed a command")
	}
	if _, ready := s.InterfaceCounters(device); ready {
		t.Fatal("pending directory sync published counters")
	}
	s.syncDirectory = syncCommandDirectory
	reset := read()
	if reset.EpochID == baseline.EpochID || reset.EpochReason != cpe.CounterReboot || reset.RXBytes != "0" ||
		!reset.CounterAt.Equal(now) {
		t.Fatalf("confirmed reboot did not start a zero epoch: %+v", reset)
	}

	s = open()
	s.interfaceCounterClock = func() time.Time { return now }
	if _, status := s.Execute(next); status != Confirmed || read() != reset {
		t.Fatal("restart or replay created a new epoch")
	}
	if err := s.EnableInterfaceCounters(); err != nil || read() != reset {
		t.Fatal("runtime enable replaced an existing epoch", err)
	}
	if view, ready := s.InterfaceCounters("10000000-0000-4000-8000-000000000002"); !ready || view != nil {
		t.Fatal("basic fixture did not report unsupported")
	}
}
