package simhttp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/journal"
)

func TestCapabilitiesUseAProtectedReadForTheRequestedDevice(t *testing.T) {
	const alpha = "10000000-0000-4000-8000-000000000001"
	const beta = "10000000-0000-4000-8000-000000000002"
	const unbound = "10000000-0000-4000-8000-000000000099"
	store, err := journal.Open(filepath.Join(t.TempDir(), "commands.json"), cpe.Catalog{})
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler("fixture", store)
	for _, test := range []struct {
		id, credential string
		status         int
		bound          bool
	}{
		{alpha, "", http.StatusUnauthorized, false},
		{alpha, "wrong", http.StatusUnauthorized, false},
		{alpha, "fixture", http.StatusOK, true},
		{beta, "fixture", http.StatusOK, true},
		{unbound, "fixture", http.StatusOK, false},
		{"invalid-id", "fixture", http.StatusBadRequest, false},
	} {
		request := httptest.NewRequest(http.MethodGet, "/capabilities/v1/"+test.id, nil)
		if test.credential != "" {
			request.Header.Set("Authorization", "Bearer "+test.credential)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status {
			t.Fatalf("id=%s: got HTTP %d, expected %d", test.id, response.Code, test.status)
		}
		if test.status != http.StatusOK {
			continue
		}
		if response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("a request-time profile should not be cached by intermediaries")
		}
		var reply struct {
			Version  string   `json:"version"`
			DeviceID string   `json:"deviceId"`
			Profile  string   `json:"profile"`
			Commands []string `json:"commands"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		if reply.Version != capabilitiesVersion || reply.DeviceID != test.id || reply.Commands == nil {
			t.Fatalf("uncorrelated capability: %+v", reply)
		}
		if test.bound {
			want := []string{"diagnostic.ping", "config.ntp", "device.reboot", "firmware.install", cpe.TracerouteKind}
			if test.id == alpha {
				want = append(want, "config.interface_mtu")
			}
			if reply.Profile != "nms-edu-cpe/v1" || !slices.Equal(reply.Commands, want) {
				t.Fatalf("unexpected bound capability: %+v", reply)
			}
		} else if reply.Profile != "" || len(reply.Commands) != 0 {
			t.Fatalf("unbound target gained a capability: %+v", reply)
		}
	}
}

func TestCommandsConfirmOnlyKnownTargets(t *testing.T) {
	for _, tc := range []struct {
		target, scenario, token, outcome string
		status                           int
	}{
		{"10000000-0000-4000-8000-000000000001", "success", "fixture", "succeeded", 200},
		{"10000000-0000-4000-8000-000000000002", "refused", "fixture", "refused", 200},
		{"10000000-0000-4000-8000-000000000003", "success", "fixture", "refused", 200},
		{"10000000-0000-4000-8000-000000000001", "success", "wrong", "", 401},
	} {
		body, err := json.Marshal(map[string]string{"version": commandVersion, "dispatchId": "10000000-aaaa-4000-8000-000000000001",
			"deviceId": tc.target, "kind": "diagnostic.ping", "scenario": tc.scenario})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/commands/v1", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tc.token)
		recorder := httptest.NewRecorder()
		commandHandler("fixture", cpe.Catalog{}).ServeHTTP(recorder, req)
		if recorder.Code != tc.status {
			t.Errorf("HTTP %d expected %d", recorder.Code, tc.status)
		}
		if tc.status == 200 {
			var reply struct{ Outcome, DeviceID, DispatchID string }
			if err := json.Unmarshal(recorder.Body.Bytes(), &reply); err != nil {
				t.Fatal(err)
			}
			if reply.Outcome != tc.outcome || reply.DeviceID != tc.target || reply.DispatchID != "10000000-aaaa-4000-8000-000000000001" {
				t.Errorf("wrong correlated result %#v", reply)
			}
		}
	}
}
