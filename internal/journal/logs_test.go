package journal

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"nms.local/simulator/internal/cpe"
)

func TestRecentLogsLoadsLegacyFileAndFailsFastWhileWriterHoldsLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.json")
	if err := os.WriteFile(path, []byte(`{"state":{},"journal":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path, cpe.Catalog{})
	if err != nil {
		t.Fatal(err)
	}
	const device = "10000000-0000-4000-8000-000000000001"
	if rows, available := store.RecentLogs(device); !available || rows == nil || len(rows) != 0 {
		t.Fatalf("legacy device log = %+v, available = %t", rows, available)
	}
	store.mu.Lock()
	finished := make(chan bool, 1)
	go func() {
		_, available := store.RecentLogs(device)
		finished <- available
	}()
	select {
	case available := <-finished:
		store.mu.Unlock()
		if available {
			t.Fatal("log read reported availability during a write")
		}
	case <-time.After(time.Second):
		store.mu.Unlock()
		t.Fatal("log read waited for a writer")
	}
}

func TestRecentLogsBoundsRowsAndReturnsDetachedNewestFirstCopy(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "state.json"), cpe.Catalog{})
	if err != nil {
		t.Fatal(err)
	}
	const device = "10000000-0000-4000-8000-000000000001"
	const unbound = "10000000-0000-4000-8000-000000999999"
	store.recordLog(unbound, "device.reboot", "refused")
	if _, recorded := store.data.Logs[unbound]; recorded {
		t.Fatal("a refusal for an unbound device created a synthetic log")
	}
	store.recordLog(device, "config.ntp", "succeeded")
	for range logCapacity {
		store.recordLog(device, "firmware.install", "refused")
	}
	store.recordLog(device, "device.reboot", "succeeded")
	rows, available := store.RecentLogs(device)
	if !available || len(rows) != logCapacity || rows[0].Topic != "system" || rows[1].Severity != "warning" ||
		rows[logCapacity-1].Topic != "firmware" {
		t.Fatalf("unexpected retained log: available=%t, count=%d", available, len(rows))
	}
	rows[0].Topic = "changed"
	next, available := store.RecentLogs(device)
	if !available || next[0].Topic != "system" {
		t.Fatal("reader mutated the simulator log")
	}
}
