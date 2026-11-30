package protocol

import "testing"

func TestWiFiIntentRequiresOneExactNonSecretPayload(t *testing.T) {
	valid := `{"expectedRevision":1,"action":"set_ap","radio":null,"ap":{"id":"guest","ssid":"Guest","security":"wpa2-wpa3","enabled":false}}`
	intent, ok := DecodeWiFiIntent([]byte(valid))
	if !ok || intent.AP == nil || intent.AP.Enabled || intent.Radio != nil {
		t.Fatalf("valid disabled AP intent did not decode: %+v", intent)
	}
	for _, value := range []string{
		`{"expectedRevision":1,"action":"set_ap","radio":null,"ap":{"id":"guest","ssid":"Guest","security":"wpa2-wpa3","enabled":true,"passphrase":"synthetic-extra-field"}}`,
		`{"expectedRevision":1,"action":"set_ap","radio":null,"ap":{"id":"guest","ssid":"Guest","security":"wpa2-wpa3","enabled":null}}`,
		`{"expectedRevision":1,"action":"set_radio","radio":{"channel":36,"widthMHz":40,"enabled":true},"ap":{}}`,
		`{"expectedRevision":1,"action":"set_radio","radio":{"channel":36,"channel":44,"widthMHz":40,"enabled":true},"ap":null}`,
	} {
		if _, ok := DecodeWiFiIntent([]byte(value)); ok {
			t.Errorf("accepted unexpected Wi-Fi form %s", value)
		}
	}
}
