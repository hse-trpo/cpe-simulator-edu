package journal

import (
	"time"

	"nms.local/simulator/internal/cpe"
)

const logCapacity = 64

// LogEntry is an event recorded by the simulator's device runtime.
type LogEntry struct {
	OccurredAt time.Time `json:"occurredAt"`
	Topic      string    `json:"topic"`
	Severity   string    `json:"severity"`
	Code       string    `json:"code"`
}

// recordLog appends inside the same journal write as the device effect.
// Keeping the old slice intact permits rollback before an atomic rename.
func (s *Store) recordLog(device, operation, outcome string) []LogEntry {
	previous := s.data.Logs[device]
	if profile, _ := cpe.CommandProfile(device); profile == "" {
		return previous
	}
	var topic string
	switch operation {
	case "config.ntp":
		topic = "ntp"
	case "firmware.install":
		topic = "firmware"
	case "device.reboot":
		topic = "system"
	default:
		return previous
	}
	severity, code := "info", "applied"
	if outcome == "refused" {
		severity, code = "warning", "refused"
	}
	retained := previous[max(0, len(previous)-logCapacity+1):]
	next := make([]LogEntry, len(retained)+1)
	copy(next, retained)
	next[len(retained)] = LogEntry{
		OccurredAt: time.Now().UTC(), Topic: topic, Severity: severity, Code: code,
	}
	s.data.Logs[device] = next
	return previous
}

// RecentLogs returns a detached newest-first snapshot of confirmed device events.
// An in-flight save or unconfirmed filesystem sync is reported as unavailable.
func (s *Store) RecentLogs(device string) ([]LogEntry, bool) {
	if !s.mu.TryLock() {
		return nil, false
	}
	defer s.mu.Unlock()
	if s.pendingDirectory {
		return nil, false
	}
	stored := s.data.Logs[device]
	stored = stored[max(0, len(stored)-logCapacity):]
	current := make([]LogEntry, len(stored))
	for i, entry := range stored {
		current[len(stored)-i-1] = entry
	}
	return current, true
}
