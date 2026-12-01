package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// MobileReceipt confirms a mobile configuration change at the new revision.
type MobileReceipt struct {
	Intent   cpe.MobileIntent `json:"intent"`
	Revision int64            `json:"revision"`
}

// DecodeMobileIntent requires a single exact non-secret SIM or preference payload.
func DecodeMobileIntent(raw json.RawMessage) (cpe.MobileIntent, bool) {
	var intent cpe.MobileIntent
	var slot json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "action": &intent.Action, "slot": &slot, "preferredSlot": &intent.PreferredSlot,
	}) || intent.ExpectedRevision < 1 {
		return cpe.MobileIntent{}, false
	}
	switch intent.Action {
	case "prefer_slot":
		return intent, intent.PreferredSlot != nil && bytes.Equal(bytes.TrimSpace(slot), []byte("null"))
	case "save_slot":
		var value cpe.MobileSlot
		var enabled, roaming *bool
		if intent.PreferredSlot != nil || !decodeStrictObject(bytes.NewReader(slot), map[string]any{
			"slot": &value.Slot, "name": &value.Name, "apn": &value.APN, "mode": &value.Mode, "enabled": &enabled, "allowRoaming": &roaming,
		}) || enabled == nil || roaming == nil {
			return cpe.MobileIntent{}, false
		}
		value.Enabled, value.AllowRoaming = *enabled, *roaming
		intent.Slot = &value
		return intent, true
	}
	return cpe.MobileIntent{}, false
}
