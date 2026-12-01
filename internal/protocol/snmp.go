package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// SNMPReceipt correlates a complete settings change with its installed revision.
type SNMPReceipt struct {
	Intent   cpe.SNMPIntent `json:"intent"`
	Revision uint64         `json:"revision"`
}

// DecodeSNMPIntent admits the declared profile and its closed settings.
func DecodeSNMPIntent(raw json.RawMessage) (cpe.SNMPIntent, bool) {
	var intent cpe.SNMPIntent
	var settings json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "profileId": &intent.ProfileID, "settings": &settings,
	}) {
		return cpe.SNMPIntent{}, false
	}
	var enabled *bool
	if !decodeStrictObject(bytes.NewReader(settings), map[string]any{
		"label": &intent.Settings.Label, "enabled": &enabled, "intervalSeconds": &intent.Settings.IntervalSeconds,
	}) || enabled == nil {
		return cpe.SNMPIntent{}, false
	}
	intent.Settings.Enabled = *enabled
	return intent, intent.Valid()
}

// DecodeSNMPPollIntent binds an explicit attempt to a confirmed revision and interval.
func DecodeSNMPPollIntent(raw json.RawMessage) (cpe.SNMPPollIntent, bool) {
	var intent cpe.SNMPPollIntent
	ok := decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "intervalSeconds": &intent.IntervalSeconds,
	})
	return intent, ok && intent.Valid()
}
