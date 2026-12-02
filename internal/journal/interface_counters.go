package journal

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"nms.local/simulator/internal/cpe"
)

type interfaceCounterEpochs struct {
	Baseline cpe.CounterEpoch            `json:"baseline"`
	Reboots  map[string]cpe.CounterEpoch `json:"reboots,omitempty"`
}

func (e *interfaceCounterEpochs) UnmarshalJSON(raw []byte) error {
	type wire interfaceCounterEpochs
	var input wire
	if err := json.Unmarshal(raw, &input); err != nil {
		return err
	}
	if !input.Baseline.Valid(cpe.CounterBaseline) {
		return errors.New("invalid interface counter baseline")
	}
	for id, epoch := range input.Reboots {
		if !counterDeviceID.MatchString(id) || !epoch.Valid(cpe.CounterReboot) || epoch.ID == input.Baseline.ID {
			return errors.New("invalid interface counter reboot epoch")
		}
	}
	*e = interfaceCounterEpochs(input)
	return nil
}

var counterDeviceID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// EnableInterfaceCounters seals the baseline before the server publishes the read endpoint.
func (s *Store) EnableInterfaceCounters() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return err
	}
	if s.data.InterfaceCounters.Baseline.ID != "" {
		return nil
	}
	s.data.InterfaceCounters.Baseline = cpe.NewCounterEpoch(s.interfaceCounterClock(), cpe.CounterBaseline)
	if err := s.save(); err != nil {
		if !s.pendingDirectory {
			s.data.InterfaceCounters.Baseline = cpe.CounterEpoch{}
		}
		return fmt.Errorf("save interface counter baseline: %w", err)
	}
	return nil
}

// InterfaceCounters reads a durable epoch and rejects a known backwards clock step.
func (s *Store) InterfaceCounters(id string) (snapshot *cpe.InterfaceCounterSnapshot, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.catalog.HasInterfaceCounters(id) {
		return nil, true
	}
	if err := s.confirmDirectory(); err != nil {
		return nil, false
	}
	if s.data.InterfaceCounters.Baseline.ID == "" {
		return nil, false
	}
	epoch, override := s.data.InterfaceCounters.Reboots[id]
	if !override {
		epoch = s.data.InterfaceCounters.Baseline
	}
	now := s.interfaceCounterClock().UTC().Truncate(time.Microsecond)
	if now.Before(s.interfaceCounterObserved[id]) {
		return nil, false
	}
	result, ok := cpe.ObserveInterfaceCounters(epoch, now)
	if !ok {
		return nil, false
	}
	s.interfaceCounterObserved[id] = result.ObservedAt
	return &result, true
}
