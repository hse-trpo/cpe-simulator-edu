package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// RouteReceipt identifies an exact static route mutation and its resulting revision.
type RouteReceipt struct {
	Intent   cpe.RouteIntent `json:"intent"`
	Revision int64           `json:"revision"`
}

// DecodeRouteIntent checks the required v4 fields before the actuator applies them.
func DecodeRouteIntent(raw json.RawMessage) (cpe.RouteIntent, bool) {
	var intent cpe.RouteIntent
	var key *string
	var route json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "action": &intent.Action, "key": &key, "route": &route,
	}) || intent.ExpectedRevision < 1 || key == nil || len(*key) > 40 {
		return cpe.RouteIntent{}, false
	}
	intent.Key = *key
	switch intent.Action {
	case "delete_route":
		return intent, intent.Key != "" && bytes.Equal(bytes.TrimSpace(route), []byte("null"))
	case "save_route":
		var value cpe.RouteConfig
		var distance *int
		var enabled *bool
		if decodeStrictObject(bytes.NewReader(route), map[string]any{
			"description": &value.Description, "prefix": &value.Prefix, "nextHop": &value.NextHop,
			"table": &value.Table, "distance": &distance, "enabled": &enabled,
		}) && distance != nil && enabled != nil {
			value.Distance, value.Enabled = *distance, *enabled
			intent.Route = &value
			return intent, true
		}
	}
	return cpe.RouteIntent{}, false
}
