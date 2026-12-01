package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// TR069Receipt correlates a complete settings change with its installed revision.
type TR069Receipt struct {
	Intent   cpe.TR069Intent `json:"intent"`
	Revision int64           `json:"revision"`
}

// DecodeTR069Intent admits the declared profile and its closed settings.
func DecodeTR069Intent(raw json.RawMessage) (cpe.TR069Intent, bool) {
	var intent cpe.TR069Intent
	var settings json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "profileId": &intent.ProfileID, "acsId": &intent.ACSID, "settings": &settings,
	}) {
		return cpe.TR069Intent{}, false
	}
	var enabled *bool
	if !decodeStrictObject(bytes.NewReader(settings), map[string]any{
		"label": &intent.Settings.Label, "enabled": &enabled, "intervalSeconds": &intent.Settings.IntervalSeconds,
	}) || enabled == nil {
		return cpe.TR069Intent{}, false
	}
	intent.Settings.Enabled = *enabled
	return intent, intent.Valid()
}
