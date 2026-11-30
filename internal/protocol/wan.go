package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// WANReceipt records the exact applied configuration and revision.
type WANReceipt struct {
	Intent   cpe.WANIntent `json:"intent"`
	Revision int64         `json:"revision"`
}

// DecodeWANIntent verifies the required v4 fields before the device applies them.
func DecodeWANIntent(raw json.RawMessage) (cpe.WANIntent, bool) {
	var intent cpe.WANIntent
	var key *string
	var row json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "action": &intent.Action, "key": &key, "channel": &row,
	}) || key == nil || intent.ExpectedRevision < 1 {
		return cpe.WANIntent{}, false
	}
	intent.Key = *key
	switch intent.Action {
	case "delete_channel":
		return intent, intent.Key != "" && bytes.Equal(bytes.TrimSpace(row), []byte("null"))
	case "save_channel":
		var channel cpe.WANConfig
		var address, gateway *string
		var enabled *bool
		if decodeStrictObject(bytes.NewReader(row), map[string]any{
			"name": &channel.Name, "interface": &channel.Interface, "mode": &channel.Mode,
			"address": &address, "gateway": &gateway, "distance": &channel.Distance, "enabled": &enabled,
		}) && address != nil && gateway != nil && enabled != nil {
			channel.Address, channel.Gateway, channel.Enabled = *address, *gateway, *enabled
			intent.Channel = &channel
			return intent, true
		}
	}
	return cpe.WANIntent{}, false
}
