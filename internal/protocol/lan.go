package protocol

import (
	"bytes"
	"encoding/json"

	"nms.local/simulator/internal/cpe"
)

// LANReceipt records the exact applied local network intent and revision.
type LANReceipt struct {
	Intent   cpe.LANIntent `json:"intent"`
	Revision int64         `json:"revision"`
}

// DecodeLANIntent checks the required v4 fields before the actuator applies them.
func DecodeLANIntent(raw json.RawMessage) (cpe.LANIntent, bool) {
	var intent cpe.LANIntent
	var config json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"expectedRevision": &intent.ExpectedRevision, "action": &intent.Action, "config": &config,
	}) || intent.ExpectedRevision < 1 {
		return cpe.LANIntent{}, false
	}
	switch intent.Action {
	case "clear_lan":
		return intent, bytes.Equal(bytes.TrimSpace(config), []byte("null"))
	case "save_lan":
		parsed, valid := decodeLANConfig(config)
		intent.Config = &parsed
		return intent, valid
	}
	return cpe.LANIntent{}, false
}

func decodeLANConfig(raw json.RawMessage) (cpe.LANConfig, bool) {
	var config cpe.LANConfig
	var poolData json.RawMessage
	if !decodeStrictObject(bytes.NewReader(raw), map[string]any{
		"interface": &config.Interface, "address": &config.Address, "pool": &poolData,
	}) {
		return cpe.LANConfig{}, false
	}
	if bytes.Equal(bytes.TrimSpace(poolData), []byte("null")) {
		return config, true
	}
	var pool cpe.LANPool
	var enabled *bool
	if !decodeStrictObject(bytes.NewReader(poolData), map[string]any{
		"name": &pool.Name, "network": &pool.Network, "firstAddress": &pool.FirstAddress,
		"lastAddress": &pool.LastAddress, "gateway": &pool.Gateway, "leaseMinutes": &pool.LeaseMinutes, "enabled": &enabled,
	}) || enabled == nil {
		return cpe.LANConfig{}, false
	}
	pool.Enabled = *enabled
	config.Pool = &pool
	return config, true
}
