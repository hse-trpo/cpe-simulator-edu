package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// BGPReceipt confirms a peer configuration and its resulting revision.
type BGPReceipt struct {
	Intent   cpe.BGPIntent `json:"intent"`
	Revision int64         `json:"revision"`
}

// DecodeBGPIntent checks the required v4 fields before the actuator applies them.
func DecodeBGPIntent(raw json.RawMessage) (cpe.BGPIntent, bool) {
	var intent cpe.BGPIntent
	var peer json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "action": &intent.Action, "peer": &peer,
	}) || intent.ExpectedRevision < 1 {
		return cpe.BGPIntent{}, false
	}
	switch intent.Action {
	case "clear_peer":
		return intent, bytes.Equal(bytes.TrimSpace(peer), []byte("null"))
	case "save_peer":
		var value cpe.BGPPeer
		var enabled *bool
		if !decodeStrictObject(bytes.NewReader(peer), map[string]any{
			"name": &value.Name, "remoteAddress": &value.RemoteAddress, "remoteASN": &value.RemoteASN, "enabled": &enabled,
		}) || enabled == nil {
			return cpe.BGPIntent{}, false
		}
		value.Enabled = *enabled
		intent.Peer = &value
		return intent, true
	}
	return cpe.BGPIntent{}, false
}
