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

func TestSystemResourcesTracksOnlyDurableModelBoots(t *testing.T) {
	const (
		alpha = "10000000-0000-4000-8000-000000000001"
		beta  = "10000000-0000-4000-8000-000000000002"
	)
	now := time.Date(2026, 12, 2, 5, 0, 0, 123456000, time.UTC)
	path := filepath.Join(t.TempDir(), "commands.json")
	open := func() *Store {
		t.Helper()
		s, err := Open(path, cpe.Catalog{})
		if err != nil {
			t.Fatal(err)
		}
		s.resourceClock = func() time.Time { return now }
		s.interfaceCounterClock = s.resourceClock
		return s
	}
	reboot := func(id, dispatch, scenario string) protocol.Request {
		return protocol.Request{Version: protocol.Version, DispatchID: dispatch, DeviceID: id, Kind: "device.reboot",
			Scenario: scenario, Payload: json.RawMessage("{}")}
	}
	s := open()
	if err := s.EnableInterfaceCounters(); err != nil {
		t.Fatal(err)
	}
	first := reboot(alpha, "10000000-aaaa-4000-8000-000000000001", "success")
	if _, status := s.Execute(first); status != Confirmed {
		t.Fatalf("stand-in legacy reboot: %v", status)
	}
	// The old format had a device reboot count and a counter override but no boot evidence.
	s.data.DeviceBoots = nil
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	s = open()
	read := func(device string) SystemResourceSnapshot {
		t.Helper()
		point, supported, ready := s.SystemResources(device)
		if !supported || !ready {
			t.Fatalf("missing supported resources for %s", device)
		}
		return point
	}
	file := func() []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	originalBytes := file()
	original := read(alpha)
	if original.Boot != nil || original.TotalBytes != 256<<20 || original.UsedBytes != 64<<20 ||
		!bytes.Equal(file(), originalBytes) || s.data.State[alpha].RebootCount != 1 {
		t.Fatalf("old journal fabricated a boot or changed on read: %+v", original)
	}

	// Beta has the basic profile and no LAN counter clock.
	now = now.Add(time.Second)
	betaBoot := reboot(beta, "10000000-aaaa-4000-8000-000000000002", "apply_no_response")
	s.syncDirectory = func(string) error { return errors.New("injected sync failure") }
	if _, status := s.Execute(betaBoot); status != Unavailable {
		t.Fatalf("command confirmed before sync: %v", status)
	}
	if _, _, ready := s.SystemResources(beta); ready {
		t.Fatal("read published a boot pending directory sync")
	}
	s.syncDirectory = syncCommandDirectory
	justBooted := read(beta)
	if justBooted.Boot == nil || justBooted.Boot.UptimeSeconds != 0 || justBooted.Boot.RebootCount != 1 ||
		!justBooted.Boot.BootedAt.Equal(now) || justBooted.UsedBytes != 80<<20 || read(alpha).Boot != nil {
		t.Fatalf("boot read did not preserve the exact scope or model RAM: %+v", justBooted)
	}

	now = now.Add(17*time.Second + 500*time.Millisecond)
	s = open()
	if _, status := s.Execute(betaBoot); status != Confirmed {
		t.Fatalf("exact dispatch could not be replayed after reopen: %v", status)
	}
	current := read(beta)
	if current.Boot == nil || !current.Boot.BootedAt.Equal(justBooted.Boot.BootedAt) ||
		current.Boot.UptimeSeconds != 17 || current.UsedBytes != 64<<20 {
		t.Fatalf("replay or process restart changed the boot: %+v", current)
	}
	refused := reboot(beta, "10000000-aaaa-4000-8000-000000000003", "refused")
	reply, status := s.Execute(refused)
	if status != Confirmed || reply.Outcome != "refused" || *read(beta).Boot != *current.Boot {
		t.Fatal("refusal changed the accepted boot")
	}
	s.path = filepath.Join(filepath.Dir(path), "missing", "commands.json")
	failed := reboot(beta, "10000000-aaaa-4000-8000-000000000004", "success")
	if _, status := s.Execute(failed); status != Unavailable || *read(beta).Boot != *current.Boot {
		t.Fatal("pre-rename failure changed the accepted boot")
	}
	now = now.Add(-time.Millisecond)
	if _, _, ready := s.SystemResources(beta); ready {
		t.Fatal("source published an observation after a known clock reversal")
	}
	if _, supported, ready := s.SystemResources("10000000-0000-4000-8000-000000000099"); supported || !ready {
		t.Fatal("unbound source has declared live resources")
	}
}
