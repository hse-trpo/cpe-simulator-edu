package cpe

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
)

const alphaDeviceID = "10000000-0000-4000-8000-000000000001"
const betaDeviceID = "10000000-0000-4000-8000-000000000002"

// NTPConfig contains the simulated applied NTP configuration.
type NTPConfig struct {
	Enabled bool     `json:"enabled"`
	Servers []string `json:"servers"`
}

// State tracks the revisions and values confirmed by the simulated device.
type State struct {
	StateRevision   int64      `json:"stateRevision"`
	NTPRevision     int64      `json:"ntpRevision"`
	NTP             *NTPConfig `json:"ntp"`
	FirmwareVersion string     `json:"firmwareVersion"`
	FirmwareSHA256  string     `json:"firmwareSha256"`
	RebootCount     int64      `json:"rebootCount"`
}

// NTPChange identifies the revision and values in a normalized NTP command.
type NTPChange struct {
	Revision int64
	Value    NTPConfig
}

// Firmware identifies the verified firmware version and digest.
type Firmware struct {
	Version, SHA256 string
	Data            []byte
}

// Command carries the typed intent applied by the simulator model.
type Command struct {
	DeviceID, Kind, Scenario string
	NTP                      *NTPChange
	Firmware                 *Firmware
}

// KnownDevice reports whether the simulator has a binding for this CPE ID.
func KnownDevice(id string) bool {
	return id == alphaDeviceID || id == betaDeviceID
}

// CommandProfile describes the operations available for a bound synthetic device.
func CommandProfile(id string) (string, []string) {
	if KnownDevice(id) {
		commands := []string{"diagnostic.ping", "config.ntp", "device.reboot", "firmware.install"}
		if id == alphaDeviceID {
			commands = append(commands, InterfaceMTUKind)
		}
		return "nms-edu-cpe/v1", commands
	}
	return "", []string{}
}

// Apply changes a registered synthetic device from a typed command.
// Rejected operations leave the supplied state unchanged.
func Apply(c Command, state State) (State, string) {
	if !KnownDevice(c.DeviceID) {
		return state, "device_unsupported"
	}
	if c.Scenario == "refused" {
		return state, "actuator_refused"
	}
	switch c.Kind {
	case "config.ntp":
		if c.NTP == nil || c.NTP.Revision <= state.NTPRevision || len(c.NTP.Value.Servers) > 3 ||
			(c.NTP.Value.Enabled && len(c.NTP.Value.Servers) == 0) {
			return state, "obsolete_configuration"
		}
		value := c.NTP.Value
		value.Servers = slices.Clone(value.Servers)
		state.NTPRevision = c.NTP.Revision
		state.NTP = &value
	case "firmware.install":
		if c.Firmware == nil || c.Firmware.Version == "" {
			return state, "invalid_firmware"
		}
		digest := sha256.Sum256(c.Firmware.Data)
		if len(c.Firmware.Data) == 0 || len(c.Firmware.Data) > 2048 ||
			c.Firmware.SHA256 != hex.EncodeToString(digest[:]) {
			return state, "invalid_firmware"
		}
		state.FirmwareVersion, state.FirmwareSHA256 = c.Firmware.Version, c.Firmware.SHA256
	case "device.reboot":
		state.RebootCount++
	default:
		return state, "actuator_refused"
	}
	state.StateRevision++
	return state, "applied"
}

type ProbeOutcome struct {
	Outcome   string
	Code      string
	RTTMillis *int
	NoReply   bool
}

// Probe models a fixed educational probe without initiating network traffic.
func Probe(deviceID, scenario string) (ProbeOutcome, error) {
	if !KnownDevice(deviceID) {
		return ProbeOutcome{Outcome: "refused", Code: "device_unsupported"}, nil
	}
	switch scenario {
	case "success":
		elapsed := 7
		return ProbeOutcome{Outcome: "succeeded", Code: "probe_reached", RTTMillis: &elapsed}, nil
	case "refused":
		return ProbeOutcome{Outcome: "refused", Code: "probe_refused"}, nil
	case "no_response":
		return ProbeOutcome{NoReply: true}, nil
	default:
		return ProbeOutcome{}, errors.New("invalid probe scenario")
	}
}
