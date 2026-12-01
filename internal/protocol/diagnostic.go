package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// DiagnosticVersion identifies the exact-intent diagnostic envelope and receipt.
const DiagnosticVersion = "nms-device-diagnostic/1"

// DecodeTraceIntent accepts only declared destinations and bounded IPv4 probes.
func DecodeTraceIntent(raw json.RawMessage) (cpe.TraceIntent, bool) {
	var intent cpe.TraceIntent
	ok := decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"destinationId": &intent.DestinationID, "destination": &intent.Destination,
		"maxHops": &intent.MaxHops, "timeoutPerHopMs": &intent.TimeoutPerHopMs,
	})
	return intent, ok && intent.Valid()
}

// DecodePerformanceIntent accepts only the declared peer, egress and sample budgets.
func DecodePerformanceIntent(raw json.RawMessage) (cpe.PerformanceIntent, bool) {
	var intent cpe.PerformanceIntent
	ok := decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"peerId": &intent.PeerID, "peer": &intent.Peer, "interface": &intent.Interface,
		"durationMs": &intent.DurationMs, "rateMbps": &intent.RateMbps,
	})
	return intent, ok && intent.Valid()
}

// DecodeCaptureIntent accepts only the model's bounded typed header filters.
func DecodeCaptureIntent(raw json.RawMessage) (cpe.CaptureIntent, bool) {
	var intent cpe.CaptureIntent
	ok := decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"interface": &intent.Interface, "direction": &intent.Direction, "protocol": &intent.Protocol,
		"durationMs": &intent.DurationMs, "maxBytes": &intent.MaxBytes,
	})
	return intent, ok && intent.Valid()
}
