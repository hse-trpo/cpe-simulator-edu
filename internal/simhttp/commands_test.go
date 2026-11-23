package simhttp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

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
		commandHandler("fixture").ServeHTTP(recorder, req)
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
