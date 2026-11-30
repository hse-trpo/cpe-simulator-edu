package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// DNSReceipt identifies an exact static record mutation and its resulting revision.
type DNSReceipt struct {
	Intent   cpe.DNSIntent `json:"intent"`
	Revision int64         `json:"revision"`
}

// DecodeDNSIntent checks the required v4 fields before the actuator applies them.
func DecodeDNSIntent(raw json.RawMessage) (cpe.DNSIntent, bool) {
	var intent cpe.DNSIntent
	var key *string
	var record json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "action": &intent.Action, "key": &key, "record": &record,
	}) || intent.ExpectedRevision < 1 || key == nil || len(*key) > 259 {
		return cpe.DNSIntent{}, false
	}
	intent.Key = *key
	switch intent.Action {
	case "delete_record":
		return intent, intent.Key != "" && bytes.Equal(bytes.TrimSpace(record), []byte("null"))
	case "save_record":
		var value cpe.DNSRecord
		var ttl *int
		var enabled *bool
		if decodeStrictObject(bytes.NewReader(record), map[string]any{
			"name": &value.Name, "type": &value.Type, "value": &value.Value, "ttlSeconds": &ttl, "enabled": &enabled,
		}) && ttl != nil && enabled != nil {
			value.TTLSeconds, value.Enabled = *ttl, *enabled
			intent.Record = &value
			return intent, true
		}
	}
	return cpe.DNSIntent{}, false
}
