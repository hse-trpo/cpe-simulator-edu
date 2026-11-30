package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// ConfigVersion identifies typed device-owned configuration commands.
const ConfigVersion = "nms-device-config/4"

// VLANReceipt correlates the exact mutation with the applied device revision.
type VLANReceipt struct {
	Intent   cpe.VLANIntent `json:"intent"`
	Revision int64          `json:"revision"`
}

// DecodeVLANIntent rejects duplicate fields and unexpected shape before apply.
func DecodeVLANIntent(raw json.RawMessage) (cpe.VLANIntent, bool) {
	var intent cpe.VLANIntent
	var key *string
	var row, member json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "action": &intent.Action, "key": &key,
		"interface": &row, "membership": &member,
	}) || key == nil || intent.ExpectedRevision < 1 {
		return cpe.VLANIntent{}, false
	}
	intent.Key = *key
	rowNull := bytes.Equal(bytes.TrimSpace(row), []byte("null"))
	memberNull := bytes.Equal(bytes.TrimSpace(member), []byte("null"))
	switch intent.Action {
	case "save_interface":
		if memberNull {
			intent.Interface = decodeVLANInterface(row)
			return intent, intent.Interface != nil
		}
	case "save_membership":
		if rowNull {
			intent.Membership = decodeVLANMembership(member)
			return intent, intent.Membership != nil
		}
	case "delete_interface", "delete_membership":
		return intent, rowNull && memberNull && intent.Key != ""
	}
	return cpe.VLANIntent{}, false
}

func decodeVLANInterface(raw json.RawMessage) *cpe.VLANInterface {
	var row cpe.VLANInterface
	var enabled *bool
	var comment *string
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"name": &row.Name, "parent": &row.Parent, "vlan": &row.VLAN, "mtu": &row.MTU,
		"enabled": &enabled, "comment": &comment,
	}) || enabled == nil || comment == nil {
		return nil
	}
	row.Enabled, row.Comment = *enabled, *comment
	return &row
}

func decodeVLANMembership(raw json.RawMessage) *cpe.VLANMembership {
	var row cpe.VLANMembership
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"bridge": &row.Bridge, "vlan": &row.VLAN, "tagged": &row.Tagged, "untagged": &row.Untagged,
	}) || row.Tagged == nil || row.Untagged == nil {
		return nil
	}
	return &row
}
