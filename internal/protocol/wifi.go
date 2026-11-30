package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// WiFiReceipt confirms one configuration intent at the new shared revision.
type WiFiReceipt struct {
	Intent   cpe.WiFiIntent `json:"intent"`
	Revision int64          `json:"revision"`
}

// DecodeWiFiIntent accepts exactly one non-secret radio or AP mutation.
func DecodeWiFiIntent(raw json.RawMessage) (cpe.WiFiIntent, bool) {
	var intent cpe.WiFiIntent
	var radio, ap json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "action": &intent.Action, "radio": &radio, "ap": &ap,
	}) || intent.ExpectedRevision < 1 {
		return cpe.WiFiIntent{}, false
	}
	var enabled *bool
	switch intent.Action {
	case "set_radio":
		var value cpe.WiFiRadio
		if !bytes.Equal(bytes.TrimSpace(ap), []byte("null")) || !decodeStrictObject(bytes.NewReader(radio), map[string]any{
			"channel": &value.Channel, "widthMHz": &value.WidthMHz, "enabled": &enabled,
		}) || enabled == nil {
			return cpe.WiFiIntent{}, false
		}
		value.Enabled = *enabled
		intent.Radio = &value
	case "set_ap":
		var value cpe.WiFiAP
		if !bytes.Equal(bytes.TrimSpace(radio), []byte("null")) || !decodeStrictObject(bytes.NewReader(ap), map[string]any{
			"id": &value.ID, "ssid": &value.SSID, "security": &value.Security, "enabled": &enabled,
		}) || enabled == nil {
			return cpe.WiFiIntent{}, false
		}
		value.Enabled = *enabled
		intent.AP = &value
	default:
		return cpe.WiFiIntent{}, false
	}
	return intent, true
}
