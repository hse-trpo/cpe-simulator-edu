package cpe

import (
	"cmp"
	"slices"
	"time"
)

const (
	qosWindowSeconds  = 12
	qosPacketBytes    = 1000
	qosPacketsPerMbps = 1_000_000 / (8 * qosPacketBytes)
	qosBufferPackets  = 256
)

// QoSCounter accounts for one class (ID zero is fallback) in one completed second.
type QoSCounter struct {
	ClassID    int64 `json:"classId"`
	QueueStart int   `json:"queueStart"`
	Incoming   int   `json:"incoming"`
	Sent       int   `json:"sent"`
	Dropped    int   `json:"dropped"`
	QueueEnd   int   `json:"queueEnd"`
}

// QoSSample contains the packet accounting for all enabled classes and fallback.
type QoSSample struct {
	EndedAt  time.Time    `json:"endedAt"`
	Counters []QoSCounter `json:"counters"`
}

// QoSObservation contains completed seconds of the current repeatable model window.
type QoSObservation struct {
	QoSSnapshot
	WindowStart   *time.Time  `json:"windowStart"`
	WindowSeconds int         `json:"windowSeconds"`
	PacketBytes   int         `json:"packetBytes"`
	BufferPackets int         `json:"bufferPackets"`
	Samples       []QoSSample `json:"samples"`
}

var qosFixture = [qosWindowSeconds][3]int{
	{3750, 3750, 1000}, {1000, 4500, 2500}, {1200, 1500, 3000},
	{500, 3000, 1000}, {0, 0, 0}, {0, 0, 0},
	{900, 600, 500}, {1500, 3750, 1000}, {3750, 3500, 2500},
	{1700, 3000, 1000}, {1750, 1800, 750}, {0, 0, 0},
}

// ObserveQoS computes the current bounded slice without claiming continuity across model resets.
func ObserveQoS(view QoSSnapshot) QoSObservation {
	result := QoSObservation{view, nil, qosWindowSeconds, qosPacketBytes, qosBufferPackets, []QoSSample{}}
	if view.ActivatedAt == nil || view.ObservedAt.Before(*view.ActivatedAt) {
		return result
	}
	seconds := view.ObservedAt.Unix() - view.ActivatedAt.Unix()
	completed := int(seconds % qosWindowSeconds)
	windowStart := time.Unix(view.ObservedAt.Unix()-int64(completed), 0).UTC()
	// At an exact boundary the just-completed window is still the latest observation.
	if completed == 0 && seconds > 0 {
		completed = qosWindowSeconds
		windowStart = windowStart.Add(-qosWindowSeconds * time.Second)
	}
	result.WindowStart = &windowStart
	classes := make([]QoSRow, 0, len(view.Classes)+1)
	for _, class := range view.Classes {
		if class.Enabled {
			classes = append(classes, class)
		}
	}
	slices.SortFunc(classes, func(a, b QoSRow) int {
		if a.Priority != b.Priority {
			return cmp.Compare(a.Priority, b.Priority)
		}
		return cmp.Compare(a.ID, b.ID)
	})
	classes = append(classes, QoSRow{QoSClass: QoSClass{Limit: qosCapacityMbps}})
	classIndex := make(map[int]int, len(classes)-1)
	for index, row := range classes[:len(classes)-1] {
		classIndex[row.DSCP] = index
	}

	queued := make([]int, len(classes))
	for tick, traffic := range qosFixture[:completed] {
		result.Samples = append(result.Samples, QoSSample{
			EndedAt:  windowStart.Add(time.Duration(tick+1) * time.Second),
			Counters: qosTick(classes, classIndex, queued, traffic),
		})
	}
	return result
}

func qosTick(classes []QoSRow, classIndex map[int]int, queued []int, traffic [3]int) []QoSCounter {
	counters := make([]QoSCounter, len(classes))
	for flow, dscp := range [...]int{46, 26, 0} {
		index, found := classIndex[dscp]
		if !found {
			index = len(classes) - 1
		}
		counters[index].Incoming += traffic[flow]
	}
	remaining := qosCapacityMbps * qosPacketsPerMbps
	// Reserve demanded guarantees before assigning any surplus to higher priorities.
	for i, class := range classes {
		counter := &counters[i]
		counter.ClassID, counter.QueueStart = class.ID, queued[i]
		counter.Sent = min(counter.QueueStart+counter.Incoming, class.Guarantee*qosPacketsPerMbps)
		remaining -= counter.Sent
	}
	for i, class := range classes {
		counter := &counters[i]
		outstanding := counter.QueueStart + counter.Incoming - counter.Sent
		additional := min(remaining, class.Limit*qosPacketsPerMbps-counter.Sent, outstanding)
		remaining -= additional
		counter.Sent += additional
		outstanding -= additional
		counter.QueueEnd = min(qosBufferPackets, outstanding)
		counter.Dropped = outstanding - counter.QueueEnd
		queued[i] = counter.QueueEnd
	}
	return counters
}
