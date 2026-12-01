package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// DMZReceipt confirms a committed host edit and the current node ID.
type DMZReceipt struct {
	Intent   cpe.DMZIntent `json:"intent"`
	NodeID   int64         `json:"nodeId"`
	Revision int64         `json:"revision"`
}

// DecodeDMZIntent requires an exact node mutation and a non-null allowlist.
func DecodeDMZIntent(raw json.RawMessage) (cpe.DMZIntent, bool) {
	var intent cpe.DMZIntent
	var node json.RawMessage
	var nodeID *int64
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "action": &intent.Action, "nodeId": &nodeID, "node": &node,
	}) || intent.ExpectedRevision < 1 || nodeID == nil {
		return cpe.DMZIntent{}, false
	}
	intent.NodeID = *nodeID
	switch intent.Action {
	case "delete_node":
		return intent, bytes.Equal(bytes.TrimSpace(node), []byte("null"))
	case "save_node":
		var config cpe.DMZNodeConfig
		var enabled *bool
		if !decodeStrictObject(bytes.NewReader(node), map[string]any{
			"name": &config.Name, "interface": &config.Interface, "address": &config.Address,
			"sources": &config.Sources, "enabled": &enabled,
		}) || enabled == nil || config.Sources == nil {
			return cpe.DMZIntent{}, false
		}
		config.Enabled = *enabled
		intent.Node = &config
		return intent, true
	}
	return cpe.DMZIntent{}, false
}
