package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// BridgeReceipt pairs the exact bridge or port intent with the applied L2 revision.
type BridgeReceipt struct {
	Intent   cpe.BridgeIntent `json:"intent"`
	Revision int64            `json:"revision"`
}

// DecodeBridgeIntent verifies the exact command-specific v4 payload.
func DecodeBridgeIntent(kind string, raw json.RawMessage) (cpe.BridgeIntent, bool) {
	var intent cpe.BridgeIntent
	var key *string
	var row, port json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "action": &intent.Action, "key": &key,
		"bridge": &row, "port": &port,
	}) || key == nil || intent.ExpectedRevision < 1 {
		return cpe.BridgeIntent{}, false
	}
	intent.Key = *key
	rowNull := bytes.Equal(bytes.TrimSpace(row), []byte("null"))
	portNull := bytes.Equal(bytes.TrimSpace(port), []byte("null"))
	switch {
	case kind == cpe.BridgeChangeKind && intent.Action == "delete_bridge":
		return intent, rowNull && portNull && intent.Key != ""
	case kind == cpe.BridgeChangeKind && intent.Action == "save_bridge" && portNull:
		var record cpe.BridgeSettings
		var filtering, enabled *bool
		if decodeStrictObject(bytes.NewReader(row), map[string]any{
			"name": &record.Name, "members": &record.Members, "protocol": &record.Protocol,
			"vlanFiltering": &filtering, "enabled": &enabled,
		}) && filtering != nil && enabled != nil && record.Members != nil {
			record.VLANFiltering, record.Enabled = *filtering, *enabled
			intent.Bridge = &record
			return intent, true
		}
	case kind == cpe.BridgePortChangeKind && intent.Action == "set_ingress" && rowNull && intent.Key == "":
		var change cpe.BridgePortChange
		var enabled *bool
		if decodeStrictObject(bytes.NewReader(port), map[string]any{
			"bridge": &change.Bridge, "port": &change.Port, "enabled": &enabled,
		}) && enabled != nil {
			change.Enabled = *enabled
			intent.Port = &change
			return intent, true
		}
	}
	return cpe.BridgeIntent{}, false
}
