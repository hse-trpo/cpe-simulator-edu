package cpe

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// SNMPChangeKind identifies a change to the installed model agent profile.
const SNMPChangeKind = "config.snmp"

// SNMPPollKind identifies a bounded read by the declared model collector.
const SNMPPollKind = "diagnostic.snmp_poll"

const (
	snmpProfileID   = "monitoring-v3"
	snmpCollectorID = "model-monitor"
	maxSNMPRevision = 9007199254740991
)

// SNMPSettings combines agent enablement with the assigned collector policy.
type SNMPSettings struct {
	Label           string `json:"label"`
	Enabled         bool   `json:"enabled"`
	IntervalSeconds int    `json:"intervalSeconds"`
}

// SNMPIntent applies settings at the expected agent revision.
type SNMPIntent struct {
	ExpectedRevision uint64       `json:"expectedRevision"`
	ProfileID        string       `json:"profileId"`
	Settings         SNMPSettings `json:"settings"`
}

// Valid checks the closed profile and the bounded label and interval.
func (v SNMPIntent) Valid() bool {
	return v.ExpectedRevision > 0 && v.ExpectedRevision < maxSNMPRevision &&
		v.ProfileID == snmpProfileID && validSNMPSettings(v.Settings)
}

func validSNMPSettings(v SNMPSettings) bool {
	return strings.TrimSpace(v.Label) == v.Label && len(v.Label) > 0 && len(v.Label) <= 64 &&
		utf8.ValidString(v.Label) && !strings.ContainsRune(v.Label, '\uFEFF') && strings.IndexFunc(v.Label, unicode.IsControl) < 0 && validSNMPInterval(v.IntervalSeconds)
}

func validSNMPInterval(seconds int) bool {
	switch seconds {
	case 5, 30, 60, 300:
		return true
	default:
		return false
	}
}

// SNMPAgent is the last installed model profile independent of its observation.
type SNMPAgent struct {
	Revision uint64       `json:"revision"`
	Settings SNMPSettings `json:"settings"`
}

// Valid checks the complete stored configuration.
func (a SNMPAgent) Valid() bool {
	return a.Revision > 0 && a.Revision <= maxSNMPRevision && validSNMPSettings(a.Settings)
}

func initialSNMPAgent(old SNMPAgent) SNMPAgent {
	if old.Revision > 0 {
		return old
	}
	return SNMPAgent{Revision: 1, Settings: SNMPSettings{Label: "Мониторинг CPE", IntervalSeconds: 30}}
}

// SNMPProfile is the current declared v3 read-only capability and installed state.
type SNMPProfile struct {
	SNMPAgent
	ProfileID              string `json:"profileId"`
	CollectorID            string `json:"collectorId"`
	Version                string `json:"version"`
	SecurityLevel          string `json:"securityLevel"`
	IntervalsSeconds       []int  `json:"intervalsSeconds"`
	NotificationsSupported bool   `json:"notificationsSupported"`
}

// SNMPProfile reads the existing agent state for the filtering model.
func (c Catalog) SNMPProfile(id string, old SNMPAgent) (SNMPProfile, bool) {
	if c.variant(id) != filtering {
		return SNMPProfile{}, false
	}
	return SNMPProfile{SNMPAgent: initialSNMPAgent(old), ProfileID: snmpProfileID,
		CollectorID: snmpCollectorID, Version: "v3", SecurityLevel: "authPriv",
		IntervalsSeconds: []int{5, 30, 60, 300}}, true
}

// ApplySNMP updates model settings without touching forwarding or service policies.
func (c Catalog) ApplySNMP(id, scenario string, intent SNMPIntent, old SNMPAgent) (SNMPAgent, string) {
	old = initialSNMPAgent(old)
	switch {
	case c.variant(id) != filtering:
		return old, "device_unsupported"
	case scenario == "refused" || !intent.Valid():
		return old, "invalid_snmp_change"
	case old.Revision != intent.ExpectedRevision:
		return old, "obsolete_configuration"
	case old.Settings == intent.Settings:
		return old, "snmp_unchanged"
	default:
		return SNMPAgent{Revision: old.Revision + 1, Settings: intent.Settings}, "applied"
	}
}

// SNMPPollIntent binds one explicit read to the installed collector policy.
type SNMPPollIntent struct {
	ExpectedRevision uint64 `json:"expectedRevision"`
	IntervalSeconds  int    `json:"intervalSeconds"`
}

// Valid verifies the allowed polling cadence and revision range.
func (i SNMPPollIntent) Valid() bool {
	return i.ExpectedRevision > 0 && i.ExpectedRevision <= maxSNMPRevision && validSNMPInterval(i.IntervalSeconds)
}

// SNMPPoll is the latest explicit attempt by the modeled collector.
type SNMPPoll struct {
	Intent        SNMPPollIntent `json:"intent"`
	CollectorID   string         `json:"collectorId"`
	ObservedAt    time.Time      `json:"observedAt"`
	Outcome       string         `json:"outcome"`
	AgentIdentity *string        `json:"agentIdentity"`
}

// Valid checks a persisted attempt against the active agent revision and identity.
func (p SNMPPoll) Valid(device string, agent SNMPAgent) bool {
	expected := SNMPPollIntent{ExpectedRevision: agent.Revision, IntervalSeconds: agent.Settings.IntervalSeconds}
	if !agent.Settings.Enabled || !p.Intent.Valid() || p.Intent != expected || p.CollectorID != snmpCollectorID ||
		p.ObservedAt.IsZero() || p.ObservedAt.Location() != time.UTC {
		return false
	}
	switch p.Outcome {
	case "answered":
		return p.AgentIdentity != nil && *p.AgentIdentity == modelSNMPIdentity(device)
	case "no_answer":
		return p.AgentIdentity == nil
	default:
		return false
	}
}

func modelSNMPIdentity(device string) string { return "edu/" + device }

// SNMPObservation separates the collector's result from the settings it used.
type SNMPObservation struct {
	Revision uint64    `json:"revision"`
	Enabled  bool      `json:"enabled"`
	Poll     *SNMPPoll `json:"poll"`
}

// Clone detaches the optional sample from a stored attempt.
func (p SNMPPoll) Clone() SNMPPoll {
	if p.AgentIdentity != nil {
		identity := *p.AgentIdentity
		p.AgentIdentity = &identity
	}
	return p
}

// SNMPObservation reports the latest attempt, if any, on the current revision.
func (c Catalog) SNMPObservation(id string, old SNMPAgent, latest SNMPPoll) (SNMPObservation, bool) {
	if c.variant(id) != filtering {
		return SNMPObservation{}, false
	}
	agent := initialSNMPAgent(old)
	observation := SNMPObservation{Revision: agent.Revision, Enabled: agent.Settings.Enabled}
	if latest.Valid(id, agent) {
		poll := latest.Clone()
		observation.Poll = &poll
	}
	return observation, true
}

// PollSNMP records one model attempt using the declared device/collector binding.
// The cadence is evaluated against the last attempt on this revision.
func (c Catalog) PollSNMP(id, scenario string, intent SNMPPollIntent, old SNMPAgent, prior SNMPPoll, at time.Time) (*SNMPPoll, string) {
	agent := initialSNMPAgent(old)
	if c.variant(id) != filtering {
		return nil, "device_unsupported"
	}
	if !intent.Valid() || intent.ExpectedRevision != agent.Revision || intent.IntervalSeconds != agent.Settings.IntervalSeconds {
		return nil, "obsolete_configuration"
	}
	if !agent.Settings.Enabled {
		return nil, "snmp_disabled"
	}
	at = at.UTC()
	if prior.Valid(id, agent) && at.Before(prior.ObservedAt.Add(time.Duration(intent.IntervalSeconds)*time.Second)) {
		return nil, "snmp_poll_throttled"
	}
	poll := &SNMPPoll{Intent: intent, CollectorID: snmpCollectorID, ObservedAt: at, Outcome: "no_answer"}
	if scenario != "refused" {
		identity := modelSNMPIdentity(id)
		poll.Outcome, poll.AgentIdentity = "answered", &identity
	}
	return poll, "snmp_poll_completed"
}
