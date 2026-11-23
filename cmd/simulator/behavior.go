package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
)

const managementVersion = "nms-edu-command/2"

type ntpConfig struct {
	Enabled bool     `json:"enabled"`
	Servers []string `json:"servers"`
}

type physicalState struct {
	StateRevision   int64      `json:"stateRevision"`
	NTPRevision     int64      `json:"ntpRevision"`
	NTP             *ntpConfig `json:"ntp"`
	FirmwareVersion string     `json:"firmwareVersion"`
	FirmwareSHA256  string     `json:"firmwareSha256"`
	RebootCount     int64      `json:"rebootCount"`
}

type managementRequest struct {
	Version    string          `json:"version"`
	DispatchID string          `json:"dispatchId"`
	DeviceID   string          `json:"deviceId"`
	Kind       string          `json:"kind"`
	Scenario   string          `json:"scenario"`
	Payload    json.RawMessage `json:"payload"`
}

type managementResult struct {
	Code  string         `json:"code"`
	State *physicalState `json:"state,omitempty"`
}

type managementReply struct {
	Version    string           `json:"version"`
	DispatchID string           `json:"dispatchId"`
	DeviceID   string           `json:"deviceId"`
	Outcome    string           `json:"outcome"`
	Result     managementResult `json:"result"`
}

func knownDevice(id string) bool {
	return id == "10000000-0000-4000-8000-000000000001" ||
		id == "10000000-0000-4000-8000-000000000002"
}

func applyCommand(c managementRequest, state physicalState) (physicalState, string) {
	if !knownDevice(c.DeviceID) {
		return state, "device_unsupported"
	}
	if c.Scenario == "refused" {
		return state, "actuator_refused"
	}
	switch c.Kind {
	case "config.ntp":
		var payload struct {
			Revision int64      `json:"revision"`
			NTP      *ntpConfig `json:"ntp"`
		}
		if json.Unmarshal(c.Payload, &payload) != nil || payload.NTP == nil ||
			payload.Revision <= state.NTPRevision || len(payload.NTP.Servers) > 3 ||
			(payload.NTP.Enabled && len(payload.NTP.Servers) == 0) {
			return state, "obsolete_configuration"
		}
		state.NTPRevision = payload.Revision
		state.NTP = payload.NTP
	case "firmware.install":
		var payload struct {
			Version string `json:"version"`
			SHA256  string `json:"sha256"`
			Data    string `json:"data"`
		}
		if json.Unmarshal(c.Payload, &payload) != nil || payload.Version == "" {
			return state, "invalid_firmware"
		}
		data, err := base64.StdEncoding.DecodeString(payload.Data)
		digest := sha256.Sum256(data)
		if err != nil || len(data) == 0 || len(data) > 2048 || payload.SHA256 != hex.EncodeToString(digest[:]) {
			return state, "invalid_firmware"
		}
		state.FirmwareVersion, state.FirmwareSHA256 = payload.Version, payload.SHA256
	case "device.reboot":
		state.RebootCount++
	default:
		return state, "actuator_refused"
	}
	state.StateRevision++
	return state, "applied"
}
