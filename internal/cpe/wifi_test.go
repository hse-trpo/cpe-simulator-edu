package cpe

import (
	"strings"
	"testing"
	"time"
)

func TestWiFiSharesRadioButMaintainsIndependentAssociations(t *testing.T) {
	catalog, err := ReadCatalog(strings.NewReader(manifestVersion + "\n" + configuredID + "\twifi-ap\n"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(500, 0).UTC()
	view, supported := catalog.WiFi(configuredID, WiFiState{}, start)
	if !supported || view.Revision != 1 || view.RadioID != "wifi1" ||
		len(view.APs) != 2 || view.APs[0].Enabled || view.APs[1].Enabled {
		t.Fatalf("unexpected default radio or AP configuration: %+v", view)
	}
	if _, supported = catalog.WiFi(alphaDeviceID, WiFiState{}, start); supported {
		t.Fatal("ethernet fixture unexpectedly exposes Wi-Fi")
	}

	main := view.APs[0].WiFiAP
	main.Enabled = true
	state, code := catalog.ApplyWiFi(configuredID, "success", WiFiIntent{1, "set_ap", nil, &main}, WiFiState{}, start)
	if code != "applied" || state.Revision != 2 {
		t.Fatalf("enable main: %s %+v", code, state)
	}
	clients, _ := catalog.WiFiClients(configuredID, state, start)
	if len(clients.Clients) != 0 || clients.RecheckAt == nil || !clients.RecheckAt.Equal(start.Add(wifiAssociationDelay)) {
		t.Fatalf("configured AP was presented as an immediate association: %+v", clients)
	}
	guest := view.APs[1].WiFiAP
	guest.Enabled = true
	guestAt := start.Add(3 * time.Second)
	state, code = catalog.ApplyWiFi(configuredID, "success", WiFiIntent{2, "set_ap", nil, &guest}, state, guestAt)
	if code != "applied" {
		t.Fatal(code)
	}

	sampledAt := start.Add(wifiAssociationDelay + 8*wifiSamplePeriod)
	clients, _ = catalog.WiFiClients(configuredID, state, sampledAt)
	if len(clients.Clients) != 2 || clients.Clients[0].SSID != main.SSID || clients.Clients[1].SSID != guest.SSID ||
		!clients.Clients[0].AssociatedAt.Equal(start.Add(wifiAssociationDelay)) ||
		!clients.Clients[1].AssociatedAt.Equal(guestAt.Add(wifiAssociationDelay)) {
		t.Fatalf("main and guest association clocks are not independent: %+v", clients)
	}
	samples := clients.Clients[0].Samples
	if len(samples) != wifiSampleCount || !samples[len(samples)-1].At.Equal(sampledAt) ||
		samples[0].SignalDBm != nil || samples[1].SignalDBm == nil {
		t.Fatalf("missing or unbounded RSSI readings: %+v", samples)
	}
	guest.Enabled = false
	state, code = catalog.ApplyWiFi(configuredID, "success", WiFiIntent{3, "set_ap", nil, &guest}, state, sampledAt)
	clients, _ = catalog.WiFiClients(configuredID, state, sampledAt)
	if code != "applied" || len(clients.Clients) != 1 || clients.Clients[0].APID != "main" ||
		!clients.Clients[0].AssociatedAt.Equal(start.Add(wifiAssociationDelay)) {
		t.Fatalf("guest deactivation affected the main association: %s %+v", code, clients)
	}

	radio := WiFiRadio{WiFiChannel{44, 40}, true}
	state, code = catalog.ApplyWiFi(configuredID, "success", WiFiIntent{4, "set_radio", &radio, nil}, state, sampledAt)
	clients, _ = catalog.WiFiClients(configuredID, state, sampledAt)
	if code != "applied" || len(clients.Clients) != 0 || clients.RecheckAt == nil {
		t.Fatalf("radio change did not invalidate the current association: %s %+v", code, clients)
	}
	clients, _ = catalog.WiFiClients(configuredID, state, sampledAt.Add(wifiAssociationDelay))
	if len(clients.Clients) != 1 || len(clients.Clients[0].Samples) != 1 || clients.Revision != 5 {
		t.Fatalf("reassociation retained RSSI from the prior generation: %+v", clients)
	}
}

func TestWiFiRefusesUnsafeOrConflictingConfiguration(t *testing.T) {
	catalog := Catalog{devices: map[string]variant{configuredID: wifiAP}}
	start := time.Unix(500, 0).UTC()
	for _, example := range []struct {
		intent WiFiIntent
		code   string
	}{
		{WiFiIntent{1, "set_radio", &WiFiRadio{WiFiChannel{44, 80}, true}, nil}, "invalid_wifi_change"},
		{WiFiIntent{1, "set_radio", &WiFiRadio{WiFiChannel{36, 20}, true}, nil}, "wifi_unchanged"},
		{WiFiIntent{2, "set_radio", &WiFiRadio{WiFiChannel{36, 40}, true}, nil}, "obsolete_configuration"},
		{WiFiIntent{1, "set_ap", nil, &WiFiAP{"guest", "Guest", "open", true}}, "invalid_wifi_change"},
		{WiFiIntent{1, "set_ap", nil, &WiFiAP{"guest", "Guest", "wpa3", true}}, "invalid_wifi_change"},
		{WiFiIntent{1, "set_ap", nil, &WiFiAP{"guest", "NMS-Main", "wpa2-wpa3", true}}, "wifi_ssid_conflict"},
		{WiFiIntent{1, "set_ap", nil, &WiFiAP{"main", strings.Repeat("ё", 17), "wpa3", true}}, "invalid_wifi_change"},
	} {
		state, code := catalog.ApplyWiFi(configuredID, "success", example.intent, WiFiState{}, start)
		if code != example.code || state != (WiFiState{}) {
			t.Errorf("rejection changed state or returned wrong cause: %+v, %s", state, code)
		}
	}
}
