package cpe

import (
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// WiFiChangeKind changes configured radio or AP settings on the wireless fixture.
const WiFiChangeKind = "config.wifi"

// WiFiChannel is one supported combination for the fixture's 5 GHz radio.
type WiFiChannel struct {
	Channel  int `json:"channel"`
	WidthMHz int `json:"widthMHz"`
}

// WiFiRadio holds the shared channel, width and administrative state.
type WiFiRadio struct {
	WiFiChannel
	Enabled bool `json:"enabled"`
}

// WiFiAP identifies a pre-existing AP and its editable, non-secret settings.
type WiFiAP struct {
	ID       string `json:"id"`
	SSID     string `json:"ssid"`
	Security string `json:"security"`
	Enabled  bool   `json:"enabled"`
}

// WiFiIntent changes either the shared radio or a single AP at one revision.
type WiFiIntent struct {
	ExpectedRevision int64      `json:"expectedRevision"`
	Action           string     `json:"action"`
	Radio            *WiFiRadio `json:"radio"`
	AP               *WiFiAP    `json:"ap"`
}

// Clone detaches the nested values retained in the command receipt.
func (i WiFiIntent) Clone() WiFiIntent {
	if i.Radio != nil {
		radio := *i.Radio
		i.Radio = &radio
	}
	if i.AP != nil {
		ap := *i.AP
		i.AP = &ap
	}
	return i
}

// WiFiState persists configuration and independent association anchors.
type WiFiState struct {
	Revision       int64     `json:"revision"`
	Radio          WiFiRadio `json:"radio"`
	Main           WiFiAP    `json:"main"`
	Guest          WiFiAP    `json:"guest"`
	RadioChangedAt time.Time `json:"radioChangedAt"`
	MainChangedAt  time.Time `json:"mainChangedAt"`
	GuestChangedAt time.Time `json:"guestChangedAt"`
}

// WiFiAPView describes verified AP configuration and available preprovisioned modes.
type WiFiAPView struct {
	WiFiAP
	Interface     string   `json:"interface"`
	SecurityModes []string `json:"securityModes"`
}

// WiFiSnapshot is the configuration projection. Client data and credentials are excluded.
type WiFiSnapshot struct {
	Revision   int64         `json:"revision"`
	ObservedAt time.Time     `json:"observedAt"`
	RadioID    string        `json:"radioId"`
	Band       string        `json:"band"`
	Radio      WiFiRadio     `json:"radio"`
	Channels   []WiFiChannel `json:"channels"`
	APs        []WiFiAPView  `json:"aps"`
}

const (
	wifiMain      = "main"
	wifiGuest     = "guest"
	wifiWPA3      = "wpa3"
	wifiWPA2WPA3  = "wpa2-wpa3"
	wifiRadioID   = "wifi1"
	wifiRadioBand = "5ghz"
)

func wifiChannels() []WiFiChannel {
	return []WiFiChannel{{36, 20}, {36, 40}, {36, 80}, {44, 20}, {44, 40}}
}

func wifiModes(id string) []string {
	if id == wifiMain {
		return []string{wifiWPA2WPA3, wifiWPA3}
	}
	return []string{wifiWPA2WPA3}
}

func (state WiFiState) withDefaults() WiFiState {
	if state.Revision != 0 {
		return state
	}
	return WiFiState{
		Revision: 1,
		Radio:    WiFiRadio{WiFiChannel: WiFiChannel{36, 20}, Enabled: true},
		Main:     WiFiAP{ID: wifiMain, SSID: "NMS-Main", Security: wifiWPA2WPA3},
		Guest:    WiFiAP{ID: wifiGuest, SSID: "NMS-Guest", Security: wifiWPA2WPA3},
	}
}

// WiFi reads confirmed settings without observing or returning associated clients.
func (c Catalog) WiFi(id string, state WiFiState, at time.Time) (WiFiSnapshot, bool) {
	if c.variant(id) != wifiAP {
		return WiFiSnapshot{}, false
	}
	state = state.withDefaults()
	return WiFiSnapshot{
		Revision: state.Revision, ObservedAt: at, RadioID: wifiRadioID, Band: wifiRadioBand,
		Radio: state.Radio, Channels: wifiChannels(),
		APs: []WiFiAPView{
			{WiFiAP: state.Main, Interface: wifiRadioID, SecurityModes: wifiModes(wifiMain)},
			{WiFiAP: state.Guest, Interface: "wifi1-guest", SecurityModes: wifiModes(wifiGuest)},
		},
	}, true
}

// ApplyWiFi validates and applies one typed change without claiming an association.
func (c Catalog) ApplyWiFi(id, scenario string, intent WiFiIntent, state WiFiState, at time.Time) (WiFiState, string) {
	if c.variant(id) != wifiAP {
		return state, "device_unsupported"
	}
	if scenario == "refused" {
		return state, "actuator_refused"
	}
	current := state.withDefaults()
	if current.Revision != intent.ExpectedRevision {
		return state, "obsolete_configuration"
	}
	if current.Revision >= maxSafeRevision || !validWiFiIntent(intent) {
		return state, "invalid_wifi_change"
	}
	switch intent.Action {
	case "set_radio":
		if current.Radio == *intent.Radio {
			return state, "wifi_unchanged"
		}
		current.Radio, current.RadioChangedAt = *intent.Radio, at
	case "set_ap":
		ap := *intent.AP
		active, other, changed := &current.Main, current.Guest, &current.MainChangedAt
		if ap.ID == wifiGuest {
			active, other, changed = &current.Guest, current.Main, &current.GuestChangedAt
		}
		if ap.SSID == other.SSID {
			return state, "wifi_ssid_conflict"
		}
		if ap == *active {
			return state, "wifi_unchanged"
		}
		*active, *changed = ap, at
	}
	current.Revision++
	return current, "applied"
}

func validWiFiIntent(i WiFiIntent) bool {
	switch i.Action {
	case "set_radio":
		return i.Radio != nil && i.AP == nil && slices.Contains(wifiChannels(), i.Radio.WiFiChannel)
	case "set_ap":
		if i.Radio != nil || i.AP == nil {
			return false
		}
		ap := *i.AP
		return (ap.ID == wifiMain || ap.ID == wifiGuest) && validSSID(ap.SSID) && slices.Contains(wifiModes(ap.ID), ap.Security)
	default:
		return false
	}
}

func validSSID(value string) bool {
	return len(value) > 0 && len(value) <= 32 && utf8.ValidString(value) && strings.TrimSpace(value) == value &&
		strings.IndexFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}
