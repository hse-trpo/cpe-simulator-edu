package journal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/protocol"
)

func TestCaptureExpirationKeepsDispatchIdentity(t *testing.T) {
	const device = "10000000-0000-4000-8000-000000000075"
	catalog, err := cpe.ReadCatalog(strings.NewReader("nms-sim-profiles/1\n" + device + "\tfiltering\n"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "commands.json")
	store, err := Open(path, catalog)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	store.captureClock = func() time.Time { return now }
	command := protocol.Request{Version: protocol.DiagnosticVersion, Kind: cpe.CaptureKind, Scenario: "apply_no_response",
		DispatchID: "10000000-aaaa-4000-8000-000000000076", DeviceID: device,
		Payload: json.RawMessage(`{"interface":"wan1","direction":"rx","protocol":"udp","durationMs":400,"maxBytes":512}`)}
	reply, status := store.Execute(command)
	if status != Confirmed || reply.Outcome != "succeeded" || reply.Result.Capture == nil {
		t.Fatalf("capture returned status %d and %s", status, reply.Outcome)
	}
	report := reply.Result.Capture
	if report.Completion != "row_limit" || len(report.Rows) != 16 || report.HeaderBytes != 448 {
		t.Fatalf("unexpected bound in %#v", report)
	}
	if store.data.Journal[command.DispatchID].Reply.Result.Capture != nil {
		t.Fatal("dispatch index keeps raw rows")
	}
	reopened, err := Open(path, catalog)
	if err != nil {
		t.Fatal(err)
	}
	reopened.captureClock = func() time.Time { return now }
	recovered, status := reopened.Lookup(command.DispatchID)
	if status != Confirmed || !reflect.DeepEqual(recovered, reply) {
		t.Fatal("exact receipt changed on restart")
	}
	now = now.Add(sourceCaptureTTL)
	receipt, status := reopened.Lookup(command.DispatchID)
	if status != Expired || receipt.Result.Capture != nil || len(reopened.data.CaptureArtifacts) != 1 {
		t.Fatalf("expired rows exposed or lookup modified data: %d %#v", status, receipt)
	}
	if err := reopened.PurgeExpiredCaptures(); err != nil {
		t.Fatal(err)
	}
	receipt, status = reopened.Execute(command)
	if status != Expired || receipt.Result.Capture != nil || len(reopened.data.CaptureArtifacts) != 0 ||
		len(reopened.data.Journal) != 1 {
		t.Fatal("expired command recreated captured headers")
	}
	content, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(content), "203.0.113.11") || strings.Contains(string(content), "\"rows\"") {
		t.Fatal("expired headers remained on disk")
	}
}

func TestCaptureModelDistinguishesLimitsAndEmptySelection(t *testing.T) {
	const device = "10000000-0000-4000-8000-000000000075"
	catalog, err := cpe.ReadCatalog(strings.NewReader("nms-sim-profiles/1\n" + device + "\tfiltering\n"))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	req := cpe.CaptureIntent{Interface: "wan1", Direction: "rx", Protocol: "tcp", DurationMs: 200, MaxBytes: 128}
	report, code := catalog.Capture(device, "success", req, at)
	if code != "capture_completed" || report.Completion != "window_complete" || report.Rows == nil ||
		len(report.Rows) != 0 || report.HeaderBytes != 0 {
		t.Fatal("empty model window not confirmed")
	}
	req.Protocol = "udp"
	report, code = catalog.Capture(device, "success", req, at)
	if code != "capture_completed" || report.Completion != "byte_limit" || len(report.Rows) != 4 ||
		report.HeaderBytes != 112 || report.NextHeaderBytes == nil || *report.NextHeaderBytes != 28 {
		t.Fatalf("unexpected byte cap %#v", report)
	}
}
