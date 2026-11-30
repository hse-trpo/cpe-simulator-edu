package protocol

import (
	"bytes"
	"encoding/json"
	"io"

	"nms.local/simulator/internal/cpe"
)

// DecodeInterfaceMTU accepts one unambiguous v3 payload.
func DecodeInterfaceMTU(raw json.RawMessage) (cpe.InterfaceMTUChange, bool) {
	var intent cpe.InterfaceMTUChange
	fields := map[string]any{"interfaceId": &intent.InterfaceID, "expectedRevision": &intent.ExpectedRevision, "mtu": &intent.MTU}
	valid := decodeStrictObject(bytes.NewReader(raw), fields)
	return intent, valid && intent.InterfaceID != "" && intent.ExpectedRevision >= 1 && intent.MTU > 0
}

// DecodeStrictCommand verifies the required v3 and v4 envelope fields.
func DecodeStrictCommand(raw io.Reader) (Request, bool) {
	var request Request
	fields := map[string]any{"version": &request.Version, "dispatchId": &request.DispatchID, "deviceId": &request.DeviceID,
		"kind": &request.Kind, "scenario": &request.Scenario, "payload": &request.Payload}
	valid := decodeStrictObject(raw, fields)
	return request, valid
}

func decodeStrictObject(raw io.Reader, fields map[string]any) bool {
	decoder := json.NewDecoder(raw)
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return false
	}
	for decoder.More() {
		key, err := decoder.Token()
		name, _ := key.(string)
		dst, expected := fields[name]
		if err != nil || !expected || decoder.Decode(dst) != nil {
			return false
		}
		delete(fields, name)
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') || len(fields) != 0 {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}
