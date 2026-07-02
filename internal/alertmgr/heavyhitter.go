package alertmgr

import (
	"encoding/json"
	"sort"
	"sync"
)

type RankedSignature struct {
	Signature string
	Count     float64
	Decision  AlertDecision
}

type HeavyHitterTracker struct {
	mu sync.Mutex

	counts      map[string]float64
	decayFactor float64
	minSurvive  float64
}

func NewHeavyHitterTracker(decayFactor, minSurvive float64) *HeavyHitterTracker {
	return &HeavyHitterTracker{
		counts:      make(map[string]float64),
		decayFactor: decayFactor,
		minSurvive:  minSurvive,
	}
}

func (h *HeavyHitterTracker) Record(sig AlertSignature) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.counts[sig.String()]++
}

func (h *HeavyHitterTracker) CountOf(sig AlertSignature) float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.counts[sig.String()]
}

func (h *HeavyHitterTracker) ShouldEscalate(sig AlertSignature, threshold int64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.counts[sig.String()] >= float64(threshold)
}

func (h *HeavyHitterTracker) TopK(k int, escalationThreshold int64) []RankedSignature {
	h.mu.Lock()
	rows := make([]RankedSignature, 0, len(h.counts))
	for sig, count := range h.counts {
		decision := Suppressed
		if escalationThreshold > 0 && count >= float64(escalationThreshold) {
			decision = Escalate
		}

		rows = append(rows, RankedSignature{
			Signature: sig,
			Count:     count,
			Decision:  decision,
		})
	}
	h.mu.Unlock()

	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Signature < rows[j].Signature
	})

	if k > 0 && len(rows) > k {
		rows = rows[:k]
	}
	return rows
}

func (h *HeavyHitterTracker) Decay() {
	h.mu.Lock()
	defer h.mu.Unlock()

	for sig, count := range h.counts {
		count *= h.decayFactor
		if count < h.minSurvive {
			delete(h.counts, sig)
			continue
		}
		h.counts[sig] = count
	}
}

func (h *HeavyHitterTracker) Len() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.counts)
}

type hhSnapshot struct {
	Version int
	Counts  map[string]float64
}

func (h *HeavyHitterTracker) Snapshot() (json.RawMessage, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	cp := make(map[string]float64, len(h.counts))
	for k, v := range h.counts {
		cp[k] = v
	}
	return json.Marshal(hhSnapshot{Version: 1, Counts: cp})
}

func (h *HeavyHitterTracker) Restore(data json.RawMessage) error {
	var snap hhSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return err
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if snap.Counts == nil {
		h.counts = make(map[string]float64)
	} else {
		h.counts = snap.Counts
	}
	return nil
}
