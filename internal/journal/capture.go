package journal

import (
	"errors"
	"maps"
	"time"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/protocol"
)

const sourceCaptureTTL = 2 * time.Minute
const sourceCaptureLimit = 64

func (s *Store) validateCaptureStorage() error {
	if len(s.data.CaptureArtifacts) > sourceCaptureLimit {
		return errors.New("capture receipt capacity exceeded")
	}
	for id, artifact := range s.data.CaptureArtifacts {
		entry, found := s.data.Journal[id]
		if !found || !isRecordedCapture(entry.Reply) || artifact == nil || artifact.CapturedAt.IsZero() ||
			!artifact.Intent.Valid() || len(artifact.Rows) > 16 {
			return errors.New("invalid capture receipt storage")
		}
	}
	for _, entry := range s.data.Journal {
		if entry.Reply.Result.Capture != nil {
			return errors.New("capture rows in durable dispatch index")
		}
	}
	return nil
}

func isRecordedCapture(reply protocol.Reply) bool {
	return reply.Version == protocol.DiagnosticVersion && reply.Kind == cpe.CaptureKind && reply.Result.Code == "capture_completed"
}

// The caller owns mu. An old tombstone still prevents a second execution.
func (s *Store) recordedReply(entry recordedDispatch) (protocol.Reply, Status) {
	reply := entry.Reply.Clone()
	if isRecordedCapture(reply) {
		report := s.data.CaptureArtifacts[reply.DispatchID]
		if report == nil || !s.captureClock().Before(report.CapturedAt.Add(sourceCaptureTTL)) {
			return reply, Expired
		}
		detached := report.Clone()
		reply.Result.Capture = &detached
	}
	return reply, Confirmed
}

func (s *Store) pruneExpiredCaptures(now time.Time) bool {
	changed := false
	for id, report := range s.data.CaptureArtifacts {
		if !now.Before(report.CapturedAt.Add(sourceCaptureTTL)) {
			delete(s.data.CaptureArtifacts, id)
			changed = true
		}
	}
	return changed
}

// PurgeExpiredCaptures bounds source retention without removing dispatch identity.
func (s *Store) PurgeExpiredCaptures() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return err
	}
	previous := maps.Clone(s.data.CaptureArtifacts)
	if !s.pruneExpiredCaptures(s.captureClock()) {
		return nil
	}
	if err := s.save(); err != nil {
		if !s.pendingDirectory {
			s.data.CaptureArtifacts = previous
		}
		return err
	}
	return nil
}
