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
