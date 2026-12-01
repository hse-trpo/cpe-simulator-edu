package journal

import (
	"errors"

	"nms.local/simulator/internal/cpe"
)

func validateSNMP(agents map[string]cpe.SNMPAgent, polls map[string]cpe.SNMPPoll) error {
	if agents == nil || polls == nil {
		return errors.New("invalid simulator SNMP state")
	}
	for _, agent := range agents {
		if !agent.Valid() {
			return errors.New("invalid simulator SNMP profile")
		}
	}
	for id, poll := range polls {
		if !poll.Valid(id, agents[id]) {
			return errors.New("invalid simulator SNMP attempt")
		}
	}
	return nil
}

// SNMPProfile reads the model agent without starting a collector attempt.
func (s *Store) SNMPProfile(id string) (snapshot cpe.SNMPProfile, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.confirmDirectory() != nil {
		return cpe.SNMPProfile{}, false, false
	}
	snapshot, supported = s.catalog.SNMPProfile(id, s.data.SNMPAgents[id])
	return snapshot, supported, true
}

// SNMPObservation reads the last collector attempt on the current agent revision.
func (s *Store) SNMPObservation(id string) (snapshot cpe.SNMPObservation, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.confirmDirectory() != nil {
		return cpe.SNMPObservation{}, false, false
	}
	snapshot, supported = s.catalog.SNMPObservation(id, s.data.SNMPAgents[id], s.data.SNMPPolls[id])
	return snapshot, supported, true
}
