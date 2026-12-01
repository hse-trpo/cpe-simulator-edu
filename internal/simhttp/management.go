package simhttp

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/journal"
	"nms.local/simulator/internal/protocol"
)

func manage(s *journal.Store, token, version string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !commandAuthorized(r, token) {
			http.Error(w, "Unauthorized", 401)
			return
		}
		command, valid := decodeManagement(http.MaxBytesReader(w, r.Body, 8192), version)
		if !valid ||
			command.Version != version || !uuidPattern.MatchString(command.DispatchID) ||
			!uuidPattern.MatchString(command.DeviceID) || !strings.HasPrefix(string(command.Payload), "{") {
			http.Error(w, "Invalid command", 400)
			return
		}
		if !validManagementKind(version, command.Kind) {
			http.Error(w, "Invalid kind", 400)
			return
		}
		switch command.Scenario {
		case "success", "refused", "no_response", "apply_no_response":
		default:
			http.Error(w, "Invalid scenario", 400)
			return
		}
		reply, status := s.Execute(command)
		if status == journal.NoReply || (status == journal.Confirmed && command.Scenario == "apply_no_response") {
			waitWithoutReply(r)
			return
		}
		if status != journal.Confirmed {
			code := http.StatusServiceUnavailable
			switch status {
			case journal.Conflict:
				code = http.StatusConflict
			case journal.InvalidRequest:
				code = http.StatusBadRequest
			case journal.Expired:
				code = http.StatusGone
			}
			http.Error(w, http.StatusText(code), code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	}
}

func decodeManagement(body io.Reader, version string) (protocol.Request, bool) {
	if version == protocol.InterfaceVersion || version == protocol.ConfigVersion || version == protocol.DiagnosticVersion {
		return protocol.DecodeStrictCommand(body)
	}
	var command protocol.Request
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	valid := decoder.Decode(&command) == nil && decoder.Decode(new(any)) == io.EOF
	return command, valid
}

func validManagementKind(version, kind string) bool {
	if version == protocol.DiagnosticVersion {
		return kind == cpe.TracerouteKind || kind == cpe.PerformanceKind || kind == cpe.CaptureKind || kind == cpe.SNMPPollKind
	}
	if version == protocol.ConfigVersion {
		switch kind {
		case cpe.VLANChangeKind, cpe.BridgeChangeKind, cpe.BridgePortChangeKind, cpe.WANChangeKind, cpe.LANChangeKind, cpe.DNSChangeKind, cpe.RouteChangeKind, cpe.BGPChangeKind, cpe.WiFiChangeKind, cpe.MobileChangeKind, cpe.FirewallChangeKind, cpe.NATChangeKind, cpe.DMZChangeKind, cpe.ServiceAccessChangeKind, cpe.QoSChangeKind, cpe.VPNChangeKind, cpe.SNMPChangeKind, cpe.TR069ChangeKind:
			return true
		}
		return false
	}
	if version == protocol.InterfaceVersion {
		return kind == cpe.InterfaceMTUKind
	}
	switch kind {
	case "config.ntp", "device.reboot", "firmware.install":
		return true
	}
	return false
}

func lookup(s *journal.Store, token, version string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !commandAuthorized(r, token) {
			http.Error(w, "Unauthorized", 401)
			return
		}
		reply, status := s.Lookup(r.PathValue("id"))
		if status == journal.Unavailable {
			http.Error(w, "Receipt durability unconfirmed", 503)
			return
		}
		if status == journal.NoReply || reply.Version != version {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if status == journal.Expired {
			http.Error(w, "Header receipt expired", http.StatusGone)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	}
}

func waitWithoutReply(r *http.Request) {
	select {
	case <-r.Context().Done():
	case <-time.After(3 * time.Second):
	}
}
