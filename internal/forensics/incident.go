package forensics

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/sonic-net/sonic-shadow-analytics/pkg/sonicdb"
)

type FilterFn func(sonicdb.KeyEvent) bool

type IncidentSummary struct {
	WindowStart time.Time
	WindowEnd   time.Time
	TotalEvents int
	TopEntities []EntityTimeline
	Anomalies   []string
}

type EntityTimeline struct {
	Table       string
	Key         string
	Events      []sonicdb.KeyEvent
	EventCount  int
	Transitions int
	Flaps       int
}

type Thresholds struct {
	FlapCount               int
	HighFreqCount           int
	HighFreqWindow          time.Duration
	TrackerTransitionFields []string
}

func DefaultThresholds() Thresholds {
	return Thresholds{
		FlapCount:               5,
		HighFreqCount:           30,
		HighFreqWindow:          time.Minute,
		TrackerTransitionFields: []string{"oper_status", "state", "admin_status"},
	}
}

type ringSource interface {
	Since(t time.Time) []sonicdb.KeyEvent
}

type IncidentBuilder struct {
	ring       ringSource
	thresholds Thresholds
	detectors  []anomalyDetector
}

func NewIncidentBuilder(r ringSource, th Thresholds) *IncidentBuilder {
	b := &IncidentBuilder{ring: r, thresholds: th}
	b.detectors = []anomalyDetector{
		flapRateDetector(th),
		highFrequencyDetector(th),
		deletionRecreationDetector(),
	}
	return b
}

func (b *IncidentBuilder) AddDetector(d anomalyDetector) {
	b.detectors = append(b.detectors, d)
}

func (b *IncidentBuilder) BuildSummary(ctx context.Context, since time.Duration, filters ...FilterFn) IncidentSummary {
	end := time.Now()
	start := end.Add(-since)

	raw := b.ring.Since(start)

	events := make([]sonicdb.KeyEvent, 0, len(raw))
	for _, ev := range raw {
		if ctx.Err() != nil {
			break
		}

		if allowEvent(ev, filters) {
			events = append(events, ev)
		}
	}

	type entityKey struct {
		table, key string
	}

	groups := make(map[entityKey][]sonicdb.KeyEvent, 0)
	for _, ev := range events {
		k := entityKey{ev.Table, ev.KeyField}
		groups[k] = append(groups[k], ev)
	}

	timelines := make([]EntityTimeline, 0, len(groups))
	for k, evs := range groups {
		trans, flaps := transitionAndFlaps(evs, b.thresholds.TrackerTransitionFields)
		timelines = append(timelines, EntityTimeline{
			Table:       k.table,
			Key:         k.key,
			Events:      evs,
			EventCount:  len(evs),
			Transitions: trans,
			Flaps:       flaps,
		})
	}

	sort.SliceStable(timelines, func(i, j int) bool {
		return timelines[i].EventCount > timelines[j].EventCount
	})

	var anomalies []string
	for _, et := range timelines {
		for _, d := range b.detectors {
			if s := d(et); s != "" {
				anomalies = append(anomalies, s)
			}
		}
	}

	return IncidentSummary{
		WindowStart: start,
		WindowEnd:   end,
		TotalEvents: len(events),
		TopEntities: timelines,
		Anomalies:   anomalies,
	}
}

func transitionAndFlaps(evs []sonicdb.KeyEvent, tracked []string) (transitions, flaps int) {
	if len(tracked) == 0 || len(evs) == 0 {
		return 0, 0
	}

	sorted := make([]sonicdb.KeyEvent, len(evs))
	copy(sorted, evs)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].Timestamp.Before(sorted[j].Timestamp)
	})

	last := make(map[string]string)
	seen := make(map[string]map[string]struct{})

	for _, ev := range sorted {
		for _, f := range tracked {
			v, ok := ev.Fields[f]
			if !ok {
				continue
			}

			prev, hadPrev := last[f]
			if hadPrev && v != prev {
				transitions++
				if _, prevSeen := seen[f][v]; prevSeen {
					flaps++
				}
			}

			if seen[f] == nil {
				seen[f] = make(map[string]struct{})
			}
			seen[f][v] = struct{}{}
			last[f] = v
		}
	}
	return transitions, flaps
}

func allowEvent(ev sonicdb.KeyEvent, filters []FilterFn) bool {
	for _, f := range filters {
		if f != nil && !f(ev) {
			return false
		}
	}
	return true
}

type anomalyDetector func(EntityTimeline) string

func flapRateDetector(th Thresholds) anomalyDetector {
	return func(et EntityTimeline) string {
		if et.Flaps >= th.FlapCount {
			return fmt.Sprintf("%s|%s flapped %d times in the window",
				et.Table, et.Key, et.Flaps)
		}
		return ""
	}
}

func highFrequencyDetector(th Thresholds) anomalyDetector {
	return func(et EntityTimeline) string {
		if len(et.Events) < th.HighFreqCount {
			return ""
		}

		evs := et.Events
		left := 0
		for right := 0; right < len(evs); right++ {
			for left < right && evs[right].Timestamp.Sub(evs[left].Timestamp) > th.HighFreqWindow {
				left++
			}
			if right-left+1 >= th.HighFreqCount {
				return fmt.Sprintf("%s|%s had %d changes in %s", et.Table, et.Key, right-left+1, th.HighFreqWindow)
			}
		}
		return ""
	}
}

func deletionRecreationDetector() anomalyDetector {
	return func(et EntityTimeline) string {
		var cycles int
		sawDelete := false

		for _, ev := range et.Events {
			switch ev.Operation {
			case "del":
				sawDelete = true
			case "hset":
				cycles++
				sawDelete = false
			default:
				continue
			}
		}
		if cycles >= 2 {
			return fmt.Sprintf("%s|%s deleted and recreated %d times", et.Table, et.Key, cycles)
		}
		return ""
	}
}
