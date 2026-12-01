package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// ServiceAccessReceipt confirms the complete service policy and its resulting revision.
type ServiceAccessReceipt struct {
	Intent   cpe.ServiceAccessIntent `json:"intent"`
	Revision int64                   `json:"revision"`
}

// DecodeServiceAccessIntent admits only one exact policy edit or reset.
func DecodeServiceAccessIntent(raw json.RawMessage) (cpe.ServiceAccessIntent, bool) {
	var intent cpe.ServiceAccessIntent
	var rawPolicy json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "action": &intent.Action, "service": &intent.Service, "policy": &rawPolicy,
	}) || intent.ExpectedRevision < 1 {
		return cpe.ServiceAccessIntent{}, false
	}
	switch intent.Action {
	case "delete_policy":
		return intent, bytes.Equal(bytes.TrimSpace(rawPolicy), []byte("null"))
	case "save_policy":
		var policy cpe.ServiceAccessPolicy
		var enabled *bool
		var source *string
		if !decodeStrictObject(bytes.NewReader(rawPolicy), map[string]any{
			"name": &policy.Name, "port": &policy.Port, "source": &source, "enabled": &enabled,
		}) || enabled == nil || source == nil {
			return cpe.ServiceAccessIntent{}, false
		}
		policy.Enabled, policy.Source = *enabled, *source
		intent.Policy = &policy
		return intent, true
	}
	return cpe.ServiceAccessIntent{}, false
}
