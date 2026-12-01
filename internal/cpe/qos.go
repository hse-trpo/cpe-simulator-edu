package cpe

import (
	"slices"
	"time"
)

// QoSChangeKind changes one class of the modeled egress queue.
const QoSChangeKind = "config.qos"

const (
	qosCapacityMbps = 40
	qosMaxClasses   = 8
	qosMaxID        = 4294967295
)

// QoSClass defines one exact DSCP classifier and its egress allocation.
type QoSClass struct {
	Name      string `json:"name"`
	DSCP      int    `json:"dscp"`
	Guarantee int    `json:"guarantee"`
	Limit     int    `json:"limit"`
	Priority  int    `json:"priority"`
	Enabled   bool   `json:"enabled"`
}

// Valid checks local class bounds. Shared budgets and classifier ownership are checked on the state.
func (v QoSClass) Valid() bool {
	return validConfigLabel(v.Name, 64) && v.DSCP >= 0 && v.DSCP <= 63 &&
		v.Guarantee >= 0 && v.Guarantee <= v.Limit && v.Limit >= 1 && v.Limit <= qosCapacityMbps &&
		v.Priority >= 1 && v.Priority <= 8
}

// QoSRow adds a device-assigned identity that survives edits.
type QoSRow struct {
	ID int64 `json:"id"`
	QoSClass
}

// QoSIntent changes one class against a confirmed device revision.
type QoSIntent struct {
	ExpectedRevision int64     `json:"expectedRevision"`
	Action           string    `json:"action"`
	ClassID          int64     `json:"classId"`
	Class            *QoSClass `json:"class"`
}

// Clone keeps a stored command independent from the caller.
func (v QoSIntent) Clone() QoSIntent {
	if v.Class != nil {
		class := *v.Class
		v.Class = &class
	}
	return v
}

// Valid checks the exact edit or delete shape.
func (v QoSIntent) Valid() bool {
	if v.ExpectedRevision < 1 || v.ExpectedRevision >= maxSafeRevision || v.ClassID < 0 || v.ClassID > qosMaxID {
		return false
	}
	switch v.Action {
	case "save_class":
		return v.Class != nil && v.Class.Valid()
	case "delete_class":
		return v.ClassID > 0 && v.Class == nil
	}
	return false
}

// QoSState is the durable configuration with the activation boundary for its model.
type QoSState struct {
	Revision    int64     `json:"revision"`
	LastClassID int64     `json:"lastClassId"`
	ActivatedAt time.Time `json:"activatedAt"`
	Classes     []QoSRow  `json:"classes"`
}

// Valid checks recovered class identities, allocation and activation.
func (s QoSState) Valid() bool {
	_, offset := s.ActivatedAt.Zone()
	if s.Revision < 2 || s.Revision > maxSafeRevision || s.LastClassID < 1 || s.LastClassID > qosMaxID ||
		s.Classes == nil || len(s.Classes) > qosMaxClasses || s.ActivatedAt.IsZero() || offset != 0 ||
		!s.ActivatedAt.Equal(s.ActivatedAt.Truncate(time.Second)) {
		return false
	}
	var previous int64
	for _, row := range s.Classes {
		if row.ID <= previous || row.ID > s.LastClassID || !row.QoSClass.Valid() {
			return false
		}
		previous = row.ID
	}
	return qosAllocationRefusal(s.Classes) == ""
}

func qosAllocationRefusal(classes []QoSRow) string {
	var seen uint64
	reserved := 0
	for _, row := range classes {
		dscpBit := uint64(1) << uint(row.DSCP)
		if seen&dscpBit != 0 {
			return "qos_dscp_conflict"
		}
		seen |= dscpBit
		if row.Enabled {
			reserved += row.Guarantee
		}
	}
	if reserved > qosCapacityMbps {
		return "qos_guarantee_exceeds_capacity"
	}
	return ""
}

// QoSSnapshot exposes the current revision and egress class configuration.
type QoSSnapshot struct {
	Revision    int64      `json:"revision"`
	ObservedAt  time.Time  `json:"observedAt"`
	ActivatedAt *time.Time `json:"activatedAt"`
	Interface   string     `json:"interface"`
	Capacity    int        `json:"capacityMbps"`
	Classes     []QoSRow   `json:"classes"`
}

// QoSConfiguration reads the capability only on the synthetic model with wired egress.
func (c Catalog) QoSConfiguration(id string, state QoSState, at time.Time) (QoSSnapshot, bool) {
	if c.variant(id) != filtering {
		return QoSSnapshot{}, false
	}
	view := QoSSnapshot{max(1, state.Revision), at, nil, "wan1", qosCapacityMbps, append([]QoSRow{}, state.Classes...)}
	if state.Revision > 1 {
		view.ActivatedAt = &state.ActivatedAt
	}
	return view, true
}

// ApplyQoS changes only the QoS state and starts a distinct model run.
func (c Catalog) ApplyQoS(id, scenario string, v QoSIntent, old QoSState, at time.Time) (QoSState, int64, string) {
	if c.variant(id) != filtering {
		return old, 0, "device_unsupported"
	}
	if !v.Valid() {
		return old, 0, "qos_invalid"
	}
	if max(1, old.Revision) != v.ExpectedRevision {
		return old, 0, "obsolete_configuration"
	}
	if scenario == "refused" {
		return old, 0, "device_refused"
	}
	next := old
	next.Classes = append([]QoSRow{}, old.Classes...)
	classID := v.ClassID
	if classID == 0 {
		if len(next.Classes) >= qosMaxClasses || next.LastClassID == qosMaxID {
			return old, 0, "qos_class_capacity"
		}
		next.LastClassID++
		classID = next.LastClassID
		next.Classes = append(next.Classes, QoSRow{classID, *v.Class})
	} else {
		index := slices.IndexFunc(next.Classes, func(row QoSRow) bool { return row.ID == classID })
		if index < 0 {
			return old, 0, "qos_class_missing"
		}
		if v.Class == nil {
			next.Classes = slices.Delete(next.Classes, index, index+1)
		} else {
			if next.Classes[index].QoSClass == *v.Class {
				return old, 0, "qos_class_unchanged"
			}
			next.Classes[index].QoSClass = *v.Class
		}
	}
	if code := qosAllocationRefusal(next.Classes); code != "" {
		return old, 0, code
	}
	next.Revision = v.ExpectedRevision + 1
	// Round up to avoid presenting a fraction before the setting was applied as measured time.
	next.ActivatedAt = at.UTC().Add(time.Second - time.Nanosecond).Truncate(time.Second)
	return next, classID, "applied"
}
