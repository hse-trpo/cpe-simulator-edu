package cpe

import "time"

const (
	wifiAssociationDelay = time.Second
	wifiSamplePeriod     = 10 * time.Second
	wifiSampleCount      = 6
)

// WiFiSample preserves a missing RSSI measurement as null.
type WiFiSample struct {
	At        time.Time `json:"at"`
	SignalDBm *int      `json:"signalDbm"`
}

// WiFiClient is one current association and its bounded recent readings.
type WiFiClient struct {
	APID         string       `json:"apId"`
	MAC          string       `json:"mac"`
	Name         string       `json:"name"`
	SSID         string       `json:"ssid"`
	AssociatedAt time.Time    `json:"associatedAt"`
	RateMbps     *int         `json:"rateMbps"`
	Samples      []WiFiSample `json:"samples"`
}

// WiFiClientsSnapshot is a scoped observation and does not contain AP credentials.
type WiFiClientsSnapshot struct {
	Revision   int64        `json:"revision"`
	ObservedAt time.Time    `json:"observedAt"`
	RecheckAt  *time.Time   `json:"recheckAt"`
	Clients    []WiFiClient `json:"clients"`
}

// WiFiClients observes fixture associations independently of configuration receipts.
func (c Catalog) WiFiClients(id string, state WiFiState, at time.Time) (WiFiClientsSnapshot, bool) {
	if c.variant(id) != wifiAP {
		return WiFiClientsSnapshot{}, false
	}
	state = state.withDefaults()
	view := WiFiClientsSnapshot{Revision: state.Revision, ObservedAt: at, Clients: []WiFiClient{}}
	if state.Radio.Enabled {
		view.observe(state.Main, state.MainChangedAt, state.RadioChangedAt, at)
		view.observe(state.Guest, state.GuestChangedAt, state.RadioChangedAt, at)
	}
	return view, true
}

func (v *WiFiClientsSnapshot) observe(ap WiFiAP, apChanged, radioChanged, at time.Time) {
	if !ap.Enabled {
		return
	}
	if radioChanged.After(apChanged) {
		apChanged = radioChanged
	}
	associated := apChanged.Add(wifiAssociationDelay)
	if at.Before(associated) {
		if v.RecheckAt == nil || associated.Before(*v.RecheckAt) {
			v.RecheckAt = &associated
		}
		return
	}
	mac, name := "02:00:00:00:00:11", "Терминал"
	rate, signal := 240, -58
	if ap.ID == wifiGuest {
		mac, name = "02:00:00:00:00:12", "Гостевой клиент"
		rate, signal = 120, -73
	}
	latest := int64(at.Sub(associated) / wifiSamplePeriod)
	samples := make([]WiFiSample, 0, wifiSampleCount)
	for index := max(0, latest-wifiSampleCount+1); index <= latest; index++ {
		sample := WiFiSample{At: associated.Add(time.Duration(index) * wifiSamplePeriod)}
		// The fixture loses every fourth RSSI sample to exercise graph gaps.
		if index%4 != 3 {
			value := signal - int(index%5)
			sample.SignalDBm = &value
		}
		samples = append(samples, sample)
	}
	v.Clients = append(v.Clients, WiFiClient{
		APID: ap.ID, MAC: mac, Name: name, SSID: ap.SSID, AssociatedAt: associated, RateMbps: &rate, Samples: samples,
	})
}
