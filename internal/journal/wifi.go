package journal

import (
	"time"

	"nms.local/simulator/internal/cpe"
)

// WiFi reads a durable radio and AP configuration without client associations.
func (s *Store) WiFi(id string) (snapshot cpe.WiFiSnapshot, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.WiFiSnapshot{}, false, false
	}
	snapshot, supported = s.catalog.WiFi(id, s.data.WiFi[id], time.Now().UTC())
	return snapshot, supported, true
}

// WiFiClients reads current associations and their bounded observation history.
func (s *Store) WiFiClients(id string) (snapshot cpe.WiFiClientsSnapshot, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.WiFiClientsSnapshot{}, false, false
	}
	snapshot, supported = s.catalog.WiFiClients(id, s.data.WiFi[id], time.Now().UTC())
	return snapshot, supported, true
}
