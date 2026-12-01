package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// VPNReceipt confirms the configuration intent and shared revision, without claiming a link.
type VPNReceipt struct {
	Intent   cpe.VPNIntent `json:"intent"`
	Revision int64         `json:"revision"`
}

// DecodeVPNIntent accepts only non-secret fields of the fixed WireGuard operation.
func DecodeVPNIntent(raw json.RawMessage) (cpe.VPNIntent, bool) {
	var v cpe.VPNIntent
	var profile json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &v.ExpectedRevision, "action": &v.Action, "slotId": &v.SlotID, "profile": &profile,
	}) {
		return cpe.VPNIntent{}, false
	}
	if !bytes.Equal(bytes.TrimSpace(profile), []byte("null")) {
		var p cpe.VPNProfile
		var endpoint json.RawMessage
		var enabled *bool
		if !decodeStrictObject(bytes.NewReader(profile), map[string]any{
			"name": &p.Name, "protocol": &p.Protocol, "endpoint": &endpoint,
			"network": &p.Network, "mtu": &p.MTU, "enabled": &enabled,
		}) || enabled == nil || !decodeStrictObject(bytes.NewReader(endpoint), map[string]any{
			"address": &p.Endpoint.Address, "port": &p.Endpoint.Port,
		}) {
			return cpe.VPNIntent{}, false
		}
		p.Enabled = *enabled
		v.Profile = &p
	}
	return v, v.Valid()
}
