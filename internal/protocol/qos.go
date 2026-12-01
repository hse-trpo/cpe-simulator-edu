package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// QoSReceipt confirms the exact class operation and device-assigned identity.
type QoSReceipt struct {
	Intent   cpe.QoSIntent `json:"intent"`
	ClassID  int64         `json:"classId"`
	Revision int64         `json:"revision"`
}

// DecodeQoSIntent rejects null scalars, unknown keys and ambiguous class edits.
func DecodeQoSIntent(raw json.RawMessage) (cpe.QoSIntent, bool) {
	var intent cpe.QoSIntent
	var classID *int64
	var config json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "action": &intent.Action, "classId": &classID, "class": &config,
	}) || classID == nil {
		return cpe.QoSIntent{}, false
	}
	intent.ClassID = *classID
	if !bytes.Equal(bytes.TrimSpace(config), []byte("null")) {
		var class cpe.QoSClass
		var dscp, guarantee *int
		var enabled *bool
		if !decodeStrictObject(bytes.NewReader(config), map[string]any{
			"name": &class.Name, "dscp": &dscp, "guarantee": &guarantee, "limit": &class.Limit,
			"priority": &class.Priority, "enabled": &enabled,
		}) || dscp == nil || guarantee == nil || enabled == nil {
			return cpe.QoSIntent{}, false
		}
		class.DSCP, class.Guarantee, class.Enabled = *dscp, *guarantee, *enabled
		intent.Class = &class
	}
	return intent, intent.Valid()
}
