// author : devin_ai

package ana

import (
	"math"
	"net/netip"
)

type peer struct{ source, target netip.Addr }

type heartbeat struct {
	last      int64
	intervals []float64
	next      int
	alert     bool
}

func (e *Engine) pruneBeats(at, maxGap int64) int64 {
	oldest := at
	for key, beat := range e.beats {
		if at-beat.last > maxGap {
			delete(e.beats, key)
		} else {
			oldest = min(oldest, beat.last)
		}
	}
	return oldest
}

func (e *Engine) detectHeartbeat(batch Batch, result *Result) {
	c := e.config
	maxGap := c.BeatMaxSeconds * second
	oldest := e.pruneBeats(batch.Start*second, maxGap)
	for _, event := range batch.Outbound {
		key := peer{event.Source.Unmap(), event.Target.Unmap()}
		beat := e.beats[key]
		if beat == nil {
			if len(e.beats) >= c.BeatKeys && event.TimestampNS-oldest > maxGap {
				oldest = e.pruneBeats(event.TimestampNS, maxGap)
			}
			if len(e.beats) >= c.BeatKeys {
				result.UntrackedHeartbeat++
				continue
			}
			e.beats[key] = &heartbeat{last: event.TimestampNS}
			continue
		}
		delta := event.TimestampNS - beat.last
		if delta == 0 {
			continue
		}
		beat.last = event.TimestampNS
		if delta < c.BeatMinSeconds*second || delta > maxGap {
			beat.intervals, beat.next, beat.alert = beat.intervals[:0], 0, false
			continue
		}
		gap := float64(delta) / second
		if len(beat.intervals) < c.BeatIntervals {
			beat.intervals = append(beat.intervals, gap)
		} else {
			beat.intervals[beat.next] = gap
			beat.next = (beat.next + 1) % c.BeatIntervals
		}
		if len(beat.intervals) < c.BeatIntervals {
			continue
		}
		cv := intervalCV(beat.intervals)
		if cv <= c.BeatMaxCV && !beat.alert {
			result.Findings = append(result.Findings, Finding{
				Kind: "c2_heartbeat", Start: batch.Start, Duration: batch.Duration,
				Source: key.source, Target: key.target, TimestampNS: event.TimestampNS,
				Count: uint64(c.BeatIntervals), CV: &cv,
			})
		}
		beat.alert = cv <= c.BeatMaxCV
	}
}

func intervalCV(intervals []float64) float64 {
	var mean, variance float64
	n := float64(len(intervals))
	for _, value := range intervals {
		mean += value / n
	}
	for _, value := range intervals {
		variance += (value - mean) * (value - mean) / n
	}
	return math.Sqrt(variance) / mean
}

const hoursPerWeek = 7 * 24

type historyKey struct{ scope, key string }

type hourSlot struct {
	hour          int64
	avg, previous float64
	samples       int
	ready         bool
}

type history struct {
	lastStart int64
	lastBytes uint64
	slots     [hoursPerWeek]hourSlot
}

func (e *Engine) detectHistory(batch Batch, result *Result) {
	if len(batch.Minutes) == 0 {
		return
	}
	for key, h := range e.history {
		if batch.Start-h.lastStart > 2*hoursPerWeek*3600 {
			delete(e.history, key)
		}
	}
	c := e.config
	for _, minute := range batch.Minutes {
		key := historyKey{minute.Scope, minute.Key}
		h := e.history[key]
		if h == nil {
			if len(e.history) >= c.HistoryKeys {
				result.UntrackedHistory++
				continue
			}
			h = &history{lastStart: -120}
			e.history[key] = h
		}
		hour := minute.Start / 3600
		slot := &h.slots[hour%hoursPerWeek]
		if slot.hour != hour {
			*slot = hourSlot{
				hour: hour, previous: slot.avg,
				ready: hour-slot.hour == hoursPerWeek && slot.samples >= c.HistorySamples,
			}
		}
		if h.lastStart+60 == minute.Start {
			c.compareVolume(minute, float64(h.lastBytes), "previous_minute", result)
		}
		if slot.ready {
			c.compareVolume(minute, slot.previous, "previous_week_hour", result)
		}
		slot.samples++
		slot.avg += (float64(minute.Bytes) - slot.avg) / float64(slot.samples)
		h.lastStart, h.lastBytes = minute.Start, minute.Bytes
	}
}

func (c BehaviorConfig) compareVolume(minute TrafficMinute, baseline float64, reference string, result *Result) {
	value := float64(minute.Bytes)
	if math.Abs(value-baseline) < float64(c.HistoryBytes) {
		return
	}
	var kind string
	switch {
	case value >= baseline*c.HistoryRatio:
		kind = "traffic_spike"
	case baseline >= value*c.HistoryRatio:
		kind = "traffic_drop"
	default:
		return
	}
	result.Findings = append(result.Findings, Finding{
		Kind: kind, Start: minute.Start, Duration: 60, Scope: minute.Scope, Key: minute.Key,
		Count: minute.Bytes, Baseline: baseline, Reference: reference,
	})
}
