package cpe

import (
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	TR069ChangeKind    = "config.tr069"
	TR069ProfileID     = "periodic-inform"
	TR069ACSID         = "model-acs"
	TR069InformVersion = "nms-model-inform/1"
	TR069ReplyWindow   = 3 * time.Second
	maxTR069Revision   = 9007199254740991
)

type TR069Settings struct {
	Label           string `json:"label"`
	Enabled         bool   `json:"enabled"`
	IntervalSeconds int    `json:"intervalSeconds"`
}

func (s TR069Settings) valid() bool {
	return s.Label != "" && len(s.Label) <= 64 && utf8.ValidString(s.Label) &&
		strings.TrimSpace(s.Label) == s.Label && !strings.ContainsRune(s.Label, '\uFEFF') && !strings.ContainsFunc(s.Label, unicode.IsControl) &&
		s.IntervalSeconds >= 60 && s.IntervalSeconds <= 86400
}

type TR069Intent struct {
	ExpectedRevision int64         `json:"expectedRevision"`
	ProfileID        string        `json:"profileId"`
	ACSID            string        `json:"acsId"`
	Settings         TR069Settings `json:"settings"`
}

func (i TR069Intent) Valid() bool {
	return i.ExpectedRevision > 0 && i.ExpectedRevision < maxTR069Revision &&
		i.ProfileID == TR069ProfileID && i.ACSID == TR069ACSID && i.Settings.valid()
}

type TR069Profile struct {
	Revision  int64         `json:"revision"`
	ProfileID string        `json:"profileId"`
	ACSID     string        `json:"acsId"`
	Settings  TR069Settings `json:"settings"`
}

// TR069Inform identifies one persisted delivery attempt for an installed revision.
type TR069Inform struct {
	Version   string    `json:"version"`
	DeviceID  string    `json:"deviceId"`
	Revision  int64     `json:"revision"`
	ACSID     string    `json:"acsId"`
	AttemptID string    `json:"attemptId"`
	DueAt     time.Time `json:"dueAt"`
	SentAt    time.Time `json:"sentAt"`
}

func (i TR069Inform) Valid() bool {
	return i.Version == TR069InformVersion && i.ACSID == TR069ACSID && manifestID.MatchString(i.DeviceID) &&
		i.Revision > 0 && i.Revision <= maxTR069Revision && !i.DueAt.IsZero() && !i.SentAt.Before(i.DueAt) &&
		i.AttemptID == fmt.Sprintf("%s/%d/%d", i.DeviceID, i.Revision, i.DueAt.UnixNano())
}

type TR069Reply struct {
	Inform  TR069Inform `json:"inform"`
	Outcome string      `json:"outcome"`
}

type TR069Attempt struct {
	TR069Inform
	Outcome     string     `json:"outcome"`
	CompletedAt *time.Time `json:"completedAt"`
}

type TR069Observation struct {
	Revision int64         `json:"revision"`
	ACSID    string        `json:"acsId"`
	NextAt   *time.Time    `json:"nextAt"`
	Attempt  *TR069Attempt `json:"attempt"`
}

type TR069State struct {
	Profile TR069Profile `json:"profile"`
	NextAt  time.Time    `json:"nextAt"`
	Attempt TR069Attempt `json:"attempt"`
}

func (s TR069State) Valid(id string) bool {
	p := s.Profile
	if p.Revision < 1 || p.Revision > maxTR069Revision || p.ProfileID != TR069ProfileID ||
		p.ACSID != TR069ACSID || !p.Settings.valid() || p.Settings.Enabled == s.NextAt.IsZero() {
		return false
	}
	a := s.Attempt
	if a.AttemptID == "" {
		return a == (TR069Attempt{})
	}
	if !p.Settings.Enabled || !a.TR069Inform.Valid() || a.DeviceID != id || a.Revision != p.Revision ||
		!s.NextAt.After(a.SentAt) {
		return false
	}
	if a.CompletedAt == nil {
		return a.Outcome == "sent"
	}
	if a.CompletedAt.Before(a.SentAt) {
		return false
	}
	switch a.Outcome {
	case "answered", "refused":
		return a.CompletedAt.Before(a.SentAt.Add(TR069ReplyWindow))
	case "no_answer":
		return a.CompletedAt.Equal(a.SentAt.Add(TR069ReplyWindow))
	default:
		return false
	}
}

func (c Catalog) TR069State(id string, stored TR069State) (TR069State, bool) {
	if c.variant(id) != filtering {
		return TR069State{}, false
	}
	if stored.Profile.Revision == 0 {
		stored.Profile = TR069Profile{Revision: 1, ProfileID: TR069ProfileID, ACSID: TR069ACSID,
			Settings: TR069Settings{Label: "Периодический Inform", IntervalSeconds: 900}}
	}
	return stored, true
}

func (c Catalog) ApplyTR069(id, scenario string, intent TR069Intent, stored TR069State, now time.Time) (TR069State, string) {
	old, supported := c.TR069State(id, stored)
	switch {
	case !supported:
		return old, "device_unsupported"
	case scenario == "refused" || !intent.Valid():
		return old, "invalid_tr069_change"
	case intent.ExpectedRevision != old.Profile.Revision:
		return old, "obsolete_configuration"
	case intent.Settings == old.Profile.Settings:
		return old, "tr069_unchanged"
	}
	old.Profile.Revision++
	old.Profile.Settings = intent.Settings
	old.Attempt, old.NextAt = TR069Attempt{}, time.Time{}
	if intent.Settings.Enabled {
		old.NextAt = now.UTC().Add(time.Duration(intent.Settings.IntervalSeconds) * time.Second)
	}
	return old, "applied"
}

// StartInform advances past missed slots and emits at most one attempt.
func (s *TR069State) StartInform(id string, now time.Time) (TR069Inform, bool) {
	if s.NextAt.IsZero() || now.Before(s.NextAt) || s.Attempt.Outcome == "sent" {
		return TR069Inform{}, false
	}
	interval := time.Duration(s.Profile.Settings.IntervalSeconds) * time.Second
	due := s.NextAt.Add(now.Sub(s.NextAt) / interval * interval)
	i := TR069Inform{Version: TR069InformVersion, DeviceID: id, Revision: s.Profile.Revision, ACSID: TR069ACSID,
		DueAt: due, SentAt: now.UTC(), AttemptID: fmt.Sprintf("%s/%d/%d", id, s.Profile.Revision, due.UnixNano())}
	s.NextAt = due.Add(interval)
	s.Attempt = TR069Attempt{TR069Inform: i, Outcome: "sent"}
	return i, true
}

func (s *TR069State) FinishInform(reply TR069Reply, now time.Time) bool {
	a := &s.Attempt
	if a.Outcome != "sent" || a.AttemptID != reply.Inform.AttemptID || a.DeviceID != reply.Inform.DeviceID ||
		a.Revision != reply.Inform.Revision || a.ACSID != reply.Inform.ACSID || a.Version != reply.Inform.Version ||
		!a.DueAt.Equal(reply.Inform.DueAt) || !a.SentAt.Equal(reply.Inform.SentAt) || now.Before(a.SentAt) ||
		!now.Before(a.SentAt.Add(TR069ReplyWindow)) || (reply.Outcome != "answered" && reply.Outcome != "refused") {
		return false
	}
	complete := now.UTC()
	a.Outcome, a.CompletedAt = reply.Outcome, &complete
	return true
}

func (s *TR069State) ExpireInform(now time.Time) bool {
	cutoff := s.Attempt.SentAt.Add(TR069ReplyWindow)
	if s.Attempt.Outcome != "sent" || now.Before(cutoff) {
		return false
	}
	s.Attempt.Outcome, s.Attempt.CompletedAt = "no_answer", &cutoff
	return true
}

func (s TR069State) Observation() TR069Observation {
	result := TR069Observation{Revision: s.Profile.Revision, ACSID: s.Profile.ACSID}
	if !s.NextAt.IsZero() {
		result.NextAt = &s.NextAt
	}
	if s.Attempt.AttemptID != "" {
		if s.Attempt.CompletedAt != nil {
			t := *s.Attempt.CompletedAt
			s.Attempt.CompletedAt = &t
		}
		result.Attempt = &s.Attempt
	}
	return result
}
