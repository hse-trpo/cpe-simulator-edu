package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// FirewallReceipt confirms one rule mutation, its stable ID and configuration revision.
type FirewallReceipt struct {
	Intent   cpe.FirewallIntent `json:"intent"`
	RuleID   int64              `json:"ruleId"`
	Revision int64              `json:"revision"`
}

// DecodeFirewallIntent requires one exact operator-owned rule action.
func DecodeFirewallIntent(raw json.RawMessage) (cpe.FirewallIntent, bool) {
	var intent cpe.FirewallIntent
	var rule json.RawMessage
	var ruleID *int64
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "action": &intent.Action, "ruleId": &ruleID, "rule": &rule,
	}) || intent.ExpectedRevision < 1 || ruleID == nil {
		return cpe.FirewallIntent{}, false
	}
	intent.RuleID = *ruleID
	switch intent.Action {
	case "delete_rule":
		return intent, bytes.Equal(bytes.TrimSpace(rule), []byte("null"))
	case "save_rule":
		var value cpe.FirewallRuleConfig
		var enabled *bool
		var source, destination *string
		if !decodeStrictObject(bytes.NewReader(rule), map[string]any{
			"chain": &value.Chain, "priority": &value.Priority, "name": &value.Name, "source": &source,
			"destination": &destination, "action": &value.Action, "enabled": &enabled,
		}) || enabled == nil || source == nil || destination == nil {
			return cpe.FirewallIntent{}, false
		}
		value.Source, value.Destination, value.Enabled = *source, *destination, *enabled
		intent.Rule = &value
		return intent, true
	}
	return cpe.FirewallIntent{}, false
}
