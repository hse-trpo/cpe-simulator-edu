package journal

import (
	"slices"
	"time"
)

// FirmwareObservation is the current durable image and reboot state of a CPE.
type FirmwareObservation struct {
	StateRevision   int64     `json:"stateRevision"`
	RebootCount     int64     `json:"rebootCount"`
	FirmwareVersion string    `json:"firmwareVersion"`
	FirmwareSHA256  string    `json:"firmwareSha256"`
	ObservedAt      time.Time `json:"observedAt"`
}

// Firmware observes the current journal without repeating a dispatch or changing device state.
func (s *Store) Firmware(id string) (FirmwareObservation, bool, bool) {
	profile, commands := s.catalog.CommandProfile(id)
	if profile == "" || !slices.Contains(commands, "firmware.install") {
		return FirmwareObservation{}, false, true
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.confirmDirectory() != nil {
		return FirmwareObservation{}, false, false
	}
	state := s.data.State[id]
	return FirmwareObservation{
		StateRevision: state.StateRevision, RebootCount: state.RebootCount,
		FirmwareVersion: state.FirmwareVersion, FirmwareSHA256: state.FirmwareSHA256,
		ObservedAt: time.Now().UTC().Truncate(time.Microsecond),
	}, true, true
}
