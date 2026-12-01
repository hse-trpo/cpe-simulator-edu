package protocol

import (
	"encoding/base64"
	"encoding/json"
	"slices"

	"nms.local/simulator/internal/cpe"
)

// Version identifies the management command and receipt wire protocol.
const Version = "nms-edu-command/2"

// InterfaceVersion isolates per-interface receipts from v2 installed state.
const InterfaceVersion = "nms-device-command/3"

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
	Code          string                  `json:"code"`
	Trace         *cpe.TraceReceipt       `json:"trace,omitempty"`
	Performance   *cpe.PerformanceReceipt `json:"performance,omitempty"`
	Capture       *cpe.CaptureReceipt     `json:"capture,omitempty"`
	TR069         *TR069Receipt           `json:"tr069,omitempty"`
	SNMP          *SNMPReceipt            `json:"snmp,omitempty"`
	SNMPPoll      *cpe.SNMPPoll           `json:"snmpPoll,omitempty"`
	State         *cpe.State              `json:"state,omitempty"`
	Interface     *InterfaceReceipt       `json:"interface,omitempty"`
	VLAN          *VLANReceipt            `json:"vlan,omitempty"`
	Bridge        *BridgeReceipt          `json:"bridge,omitempty"`
	WAN           *WANReceipt             `json:"wan,omitempty"`
	LAN           *LANReceipt             `json:"lan,omitempty"`
	DNS           *DNSReceipt             `json:"dns,omitempty"`
	Route         *RouteReceipt           `json:"route,omitempty"`
	BGP           *BGPReceipt             `json:"bgp,omitempty"`
	WiFi          *WiFiReceipt            `json:"wifi,omitempty"`
	Mobile        *MobileReceipt          `json:"mobile,omitempty"`
	Firewall      *FirewallReceipt        `json:"firewall,omitempty"`
	NAT           *NATReceipt             `json:"nat,omitempty"`
	DMZ           *DMZReceipt             `json:"dmz,omitempty"`
	VPN           *VPNReceipt             `json:"vpn,omitempty"`
	QoS           *QoSReceipt             `json:"qos,omitempty"`
	ServiceAccess *ServiceAccessReceipt   `json:"serviceAccess,omitempty"`
}

// InterfaceReceipt records the applied intent against the observed revision.
type InterfaceReceipt struct {
	cpe.InterfaceMTUChange
	Revision int64 `json:"revision"`
}

// Reply correlates the command result with its original device and dispatch.
type Reply struct {
	Version    string `json:"version"`
	DispatchID string `json:"dispatchId"`
	DeviceID   string `json:"deviceId"`
	Outcome    string `json:"outcome"`
	Result     Result `json:"result"`
	Kind       string `json:"kind,omitempty"`
}

// Clone returns a reply that can be modified without changing stored state.
func (r Reply) Clone() Reply {
	if r.Result.Trace != nil {
		trace := r.Result.Trace.Clone()
		r.Result.Trace = &trace
	}
	if r.Result.Performance != nil {
		performance := r.Result.Performance.Clone()
		r.Result.Performance = &performance
	}
	if r.Result.TR069 != nil {
		settings := *r.Result.TR069
		r.Result.TR069 = &settings
	}
	if r.Result.SNMP != nil {
		settings := *r.Result.SNMP
		r.Result.SNMP = &settings
	}
	if r.Result.SNMPPoll != nil {
		poll := r.Result.SNMPPoll.Clone()
		r.Result.SNMPPoll = &poll
	}
	if r.Result.Capture != nil {
		capture := r.Result.Capture.Clone()
		r.Result.Capture = &capture
	}
	if r.Result.VPN != nil {
		result := *r.Result.VPN
		result.Intent = result.Intent.Clone()
		r.Result.VPN = &result
	}
	if r.Result.QoS != nil {
		result := *r.Result.QoS
		result.Intent = result.Intent.Clone()
		r.Result.QoS = &result
	}
	if r.Result.ServiceAccess != nil {
		result := *r.Result.ServiceAccess
		result.Intent = result.Intent.Clone()
		r.Result.ServiceAccess = &result
	}
	if r.Result.DMZ != nil {
		result := *r.Result.DMZ
		result.Intent = result.Intent.Clone()
		r.Result.DMZ = &result
	}
	if r.Result.NAT != nil {
		result := *r.Result.NAT
		result.Intent = result.Intent.Clone()
		r.Result.NAT = &result
	}
	if r.Result.Firewall != nil {
		result := *r.Result.Firewall
		result.Intent = result.Intent.Clone()
		r.Result.Firewall = &result
	}
	if r.Result.Mobile != nil {
		result := *r.Result.Mobile
		result.Intent = result.Intent.Clone()
		r.Result.Mobile = &result
	}
	if r.Result.WiFi != nil {
		result := *r.Result.WiFi
		result.Intent = result.Intent.Clone()
		r.Result.WiFi = &result
	}
	if r.Result.BGP != nil {
		result := *r.Result.BGP
		result.Intent = result.Intent.Clone()
		r.Result.BGP = &result
	}
	if r.Result.Route != nil {
		result := *r.Result.Route
		result.Intent = result.Intent.Clone()
		r.Result.Route = &result
	}
	if r.Result.DNS != nil {
		result := *r.Result.DNS
		result.Intent = result.Intent.Clone()
		r.Result.DNS = &result
	}
	if r.Result.LAN != nil {
		result := *r.Result.LAN
		result.Intent = result.Intent.Clone()
		r.Result.LAN = &result
	}
	if r.Result.WAN != nil {
		result := *r.Result.WAN
		if result.Intent.Channel != nil {
			channel := *result.Intent.Channel
			result.Intent.Channel = &channel
		}
		r.Result.WAN = &result
	}
	if r.Result.Bridge != nil {
		result := *r.Result.Bridge
		result.Intent = result.Intent.Clone()
		r.Result.Bridge = &result
	}
	if r.Result.VLAN != nil {
		result := *r.Result.VLAN
		result.Intent = result.Intent.Clone()
		r.Result.VLAN = &result
	}
	if r.Result.Interface != nil {
		result := *r.Result.Interface
		r.Result.Interface = &result
	}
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
