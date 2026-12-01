package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// NATReceipt confirms one mutation, the stable rule ID and the new table revision.
type NATReceipt struct {
	Intent   cpe.NATIntent `json:"intent"`
	RuleID   int64         `json:"ruleId"`
	Revision int64         `json:"revision"`
}

// DecodeNATIntent requires the exact tagged command without inferred defaults.
func DecodeNATIntent(raw json.RawMessage) (cpe.NATIntent, bool) {
	var intent cpe.NATIntent
	var rule json.RawMessage
	var ruleID *int64
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "action": &intent.Action, "ruleId": &ruleID, "rule": &rule,
	}) || intent.ExpectedRevision < 1 || ruleID == nil {
		return cpe.NATIntent{}, false
	}
	intent.RuleID = *ruleID
	switch intent.Action {
	case "delete_rule":
		return intent, bytes.Equal(bytes.TrimSpace(rule), []byte("null"))
	case "save_rule":
		var value cpe.NATRuleConfig
		var enabled *bool
		var source, destination, protocol, target *string
		var externalPort, targetPort *int
		if !decodeStrictObject(bytes.NewReader(rule), map[string]any{
			"name": &value.Name, "priority": &value.Priority, "action": &value.Action, "interface": &value.Interface,
			"source": &source, "destination": &destination, "protocol": &protocol, "target": &target,
			"externalPort": &externalPort, "targetPort": &targetPort, "enabled": &enabled,
		}) || enabled == nil || source == nil || destination == nil || protocol == nil || target == nil ||
			externalPort == nil || targetPort == nil {
			return cpe.NATIntent{}, false
		}
		value.Source, value.Destination, value.Protocol, value.Target = *source, *destination, *protocol, *target
		value.ExternalPort, value.TargetPort, value.Enabled = *externalPort, *targetPort, *enabled
		intent.Rule = &value
		return intent, true
	}
	return cpe.NATIntent{}, false
}
