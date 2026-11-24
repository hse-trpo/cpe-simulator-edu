package protocol

import (
	"encoding/base64"
	"encoding/json"
	"nms.local/simulator/internal/cpe"
	"slices"
)

// Version identifies the management command and receipt wire protocol.
const Version = "nms-edu-command/2"

// Request is the original command envelope used for dispatch identity and replay.
type Request struct {
	Version    string          `json:"version"`
	DispatchID string          `json:"dispatchId"`
	DeviceID   string          `json:"deviceId"`
	Kind       string          `json:"kind"`
	Scenario   string          `json:"scenario"`
	Payload    json.RawMessage `json:"payload"`
}

// Result describes the simulator outcome and optional confirmed device state.
type Result struct {
	Code  string     `json:"code"`
	State *cpe.State `json:"state,omitempty"`
}

// Reply correlates the command result with its original device and dispatch.
type Reply struct {
	Version    string `json:"version"`
	DispatchID string `json:"dispatchId"`
	DeviceID   string `json:"deviceId"`
	Outcome    string `json:"outcome"`
	Result     Result `json:"result"`
}

// Clone returns a reply that can be modified without changing stored state.
func (r Reply) Clone() Reply {
	if r.Result.State != nil {
		state := *r.Result.State
		if state.NTP != nil {
			ntp := *state.NTP
			ntp.Servers = slices.Clone(ntp.Servers)
			state.NTP = &ntp
		}
		r.Result.State = &state
	}
	return r
}

// Normalize decodes the wire payload before the actuator applies typed rules.
// The original Request remains unchanged for legacy dispatch hashing.
func Normalize(request Request) cpe.Command {
	command := cpe.Command{DeviceID: request.DeviceID, Kind: request.Kind, Scenario: request.Scenario}
	switch request.Kind {
	case "config.ntp":
		var payload struct {
			Revision int64
			NTP      *cpe.NTPConfig
		}
		if json.Unmarshal(request.Payload, &payload) == nil && payload.NTP != nil {
			command.NTP = &cpe.NTPChange{Revision: payload.Revision, Value: *payload.NTP}
		}
	case "firmware.install":
		var payload struct{ Version, SHA256, Data string }
		if json.Unmarshal(request.Payload, &payload) == nil {
			data, err := base64.StdEncoding.DecodeString(payload.Data)
			if err == nil {
				command.Firmware = &cpe.Firmware{Version: payload.Version, SHA256: payload.SHA256, Data: data}
			}
		}
	}
	return command
}
