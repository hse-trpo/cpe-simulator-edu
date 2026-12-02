package simhttp

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"regexp"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/journal"
	"nms.local/simulator/internal/protocol"
)

const commandVersion = "nms-edu-command/1"

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// NewHandler binds versioned wire routes to the supplied lab credential and journal.
// Process configuration and listener lifetime belong to cmd/simulator.
func NewHandler(token string, store *journal.Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /capabilities/v1/{id}", readCapabilities(token, store.Catalog()))
	mux.HandleFunc("GET /logs/v1/{id}", readLogs(store, token))
	mux.HandleFunc("GET /interfaces/v1/{id}", readInterfaces(store, token))
	mux.HandleFunc("GET /interface-counters/v1/{id}", readInterfaceCounters(store, token))
	mux.HandleFunc("GET /firmware-state/v1/{id}", readConfiguration(store, token, "nms-device-firmware-state/1", store.Firmware))
	mux.HandleFunc("GET /system-resources/v1/{id}", readConfiguration(store, token, "nms-device-system-resources/1", store.SystemResources))
	mux.HandleFunc("GET /vlan/v1/{id}", readConfiguration(store, token, "nms-device-vlan/1", store.VLAN))
	mux.HandleFunc("GET /bridge/v1/{id}", readConfiguration(store, token, "nms-device-bridge/1", store.Bridge))
	mux.HandleFunc("GET /wan/v1/{id}", readConfiguration(store, token, "nms-device-wan/1", store.WAN))
	mux.HandleFunc("GET /lan/v1/{id}", readConfiguration(store, token, "nms-device-lan/1", store.LAN))
	mux.HandleFunc("GET /dns/v1/{id}", readConfiguration(store, token, "nms-device-dns/1", store.DNS))
	mux.HandleFunc("GET /routes/v1/{id}", readConfiguration(store, token, "nms-device-route/1", store.Routes))
	mux.HandleFunc("GET /routes/v2/{id}", readConfiguration(store, token, "nms-device-route/2", store.RoutesWithBGP))
	mux.HandleFunc("GET /wifi/v1/{id}", readConfiguration(store, token, "nms-device-wifi/1", store.WiFi))
	mux.HandleFunc("GET /wifi-clients/v1/{id}", readConfiguration(store, token, "nms-device-wifi-clients/1", store.WiFiClients))
	mux.HandleFunc("GET /mobile/v1/{id}", readConfiguration(store, token, "nms-device-mobile/1", store.MobileConfig))
	mux.HandleFunc("GET /mobile-status/v1/{id}", readConfiguration(store, token, "nms-device-mobile-status/1", store.MobileStatus))
	mux.HandleFunc("GET /vpn/v1/{id}", readConfiguration(store, token, "nms-device-vpn/1", store.VPN))
	mux.HandleFunc("GET /vpn-observation/v1/{id}", readConfiguration(store, token, "nms-device-vpn-observation/1", store.VPNObservation))
	mux.HandleFunc("GET /qos/v1/{id}", readConfiguration(store, token, "nms-device-qos/1", store.QoS))
	mux.HandleFunc("GET /qos-observation/v1/{id}", readConfiguration(store, token, "nms-device-qos-observation/1", store.QoSObservation))
	mux.HandleFunc("GET /service-access/v1/{id}", readConfiguration(store, token, "nms-device-service-access/1", store.ServiceAccess))
	mux.HandleFunc("GET /tr069/v1/{id}", readConfiguration(store, token, "nms-device-tr069/1", store.TR069Profile))
	mux.HandleFunc("GET /tr069-observation/v1/{id}", readConfiguration(store, token, "nms-device-tr069-observation/1", store.TR069Observation))
	mux.HandleFunc("GET /snmp/v1/{id}", readConfiguration(store, token, "nms-device-snmp/1", store.SNMPProfile))
	mux.HandleFunc("GET /snmp-observation/v1/{id}", readConfiguration(store, token, "nms-device-snmp-observation/1", store.SNMPObservation))
	mux.HandleFunc("GET /service-access-observation/v1/{id}", readConfiguration(store, token, "nms-device-service-access-observation/1", store.ServiceAccessObservation))
	mux.HandleFunc("GET /dmz/v1/{id}", readConfiguration(store, token, "nms-device-dmz/1", store.DMZ))
	mux.HandleFunc("GET /dmz-observation/v1/{id}", readConfiguration(store, token, "nms-device-dmz-observation/1", store.DMZObservation))
	mux.HandleFunc("GET /nat/v1/{id}", readConfiguration(store, token, "nms-device-nat/1", store.NAT))
	mux.HandleFunc("GET /nat-observation/v1/{id}", readConfiguration(store, token, "nms-device-nat-observation/1", store.NATObservation))
	mux.HandleFunc("GET /firewall/v1/{id}", readConfiguration(store, token, "nms-device-firewall/1", store.Firewall))
	mux.HandleFunc("GET /firewall-counters/v1/{id}", readConfiguration(store, token, "nms-device-firewall-counters/1", store.FirewallCounters))
	mux.HandleFunc("POST /commands/v1", commandHandler(token, store.Catalog()))
	mux.HandleFunc("POST /commands/v2", manage(store, token, protocol.Version))
	mux.HandleFunc("GET /commands/v2/results/{id}", lookup(store, token, protocol.Version))
	mux.HandleFunc("POST /commands/v3", manage(store, token, protocol.InterfaceVersion))
	mux.HandleFunc("GET /commands/v3/results/{id}", lookup(store, token, protocol.InterfaceVersion))
	mux.HandleFunc("POST /commands/v4", manage(store, token, protocol.ConfigVersion))
	mux.HandleFunc("GET /commands/v4/results/{id}", lookup(store, token, protocol.ConfigVersion))
	mux.HandleFunc("POST /commands/diagnostic/v1", manage(store, token, protocol.DiagnosticVersion))
	mux.HandleFunc("GET /commands/diagnostic/v1/results/{id}", lookup(store, token, protocol.DiagnosticVersion))
	return mux
}

func commandAuthorized(r *http.Request, token string) bool {
	return subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) == 1
}

func commandHandler(token string, catalog cpe.Catalog) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !commandAuthorized(r, token) {
			http.Error(w, "Unauthorized", 401)
			return
		}
		var command struct {
			Version    string `json:"version"`
			DispatchID string `json:"dispatchId"`
			DeviceID   string `json:"deviceId"`
			Kind       string `json:"kind"`
			Scenario   string `json:"scenario"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&command) != nil || decoder.Decode(new(any)) != io.EOF ||
			command.Version != commandVersion || !uuidPattern.MatchString(command.DispatchID) ||
			!uuidPattern.MatchString(command.DeviceID) || command.Kind != "diagnostic.ping" {
			http.Error(w, "Invalid command", 400)
			return
		}
		outcome, err := catalog.Probe(command.DeviceID, command.Scenario)
		if err != nil {
			http.Error(w, "Invalid scenario", 400)
			return
		}
		if outcome.NoReply {
			waitWithoutReply(r)
			return
		}
		result := map[string]any{"code": outcome.Code}
		if outcome.RTTMillis != nil {
			result["rttMillis"] = *outcome.RTTMillis
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"version": commandVersion,
			"dispatchId": command.DispatchID, "deviceId": command.DeviceID, "outcome": outcome.Outcome, "result": result})
	}
}
