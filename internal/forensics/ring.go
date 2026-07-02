package forensics

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/sonic-net/sonic-shadow-analytics/pkg/sonicdb"
)

type Ring struct {
	mu   sync.RWMutex
	buf  []sonicdb.KeyEvent
	head int
	size int
}

func NewRing(capacity int) *Ring {
	if capacity <= 0 {
		panic("forensics: ring capacity must be > 0")
	}

	return &Ring{
		buf: make([]sonicdb.KeyEvent, capacity),
	}
}

func (r *Ring) Push(ev sonicdb.KeyEvent) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	r.pushLocked(ev)
}

func (r *Ring) pushLocked(ev sonicdb.KeyEvent) {
	r.buf[r.head] = ev
	c := len(r.buf)
	r.head = (r.head + 1) % c

	if r.size < c {
		r.size++
	}
}

func (r *Ring) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.size
}

func (r *Ring) Since(t time.Time) []sonicdb.KeyEvent {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.size == 0 {
		return nil
	}
	c := len(r.buf)
	start := (r.head - r.size + c) % c
	var out []sonicdb.KeyEvent

	for i := 0; i < r.size; i++ {
		ev := r.buf[(start+i)%c]
		if !ev.Timestamp.Before(t) {
			out = append(out, ev)
		}
	}
	return out
}

func (r *Ring) Last(n int) []sonicdb.KeyEvent {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if n <= 0 || r.size == 0 {
		return nil
	}
	if n > r.size {
		n = r.size
	}

	c := len(r.buf)
	start := (r.head - n + c) % c
	out := make([]sonicdb.KeyEvent, n)

	for i := 0; i < n; i++ {
		out[i] = r.buf[(start+i)%c]
	}
	return out
}

func (r *Ring) SeedFromSnapshot(events []sonicdb.KeyEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.head = 0
	r.size = 0
	for _, ev := range events {
		r.pushLocked(ev)
	}
}

func (r *Ring) chronologicalLocked() []sonicdb.KeyEvent {
	if r.size == 0 {
		return nil
	}
	c := len(r.buf)
	start := (r.head - r.size + c) % c
	out := make([]sonicdb.KeyEvent, r.size)
	for i := 0; i < r.size; i++ {
		out[i] = r.buf[(start+i)%c]
	}
	return out
}

func (r *Ring) Snapshot() (json.RawMessage, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	events := r.chronologicalLocked()
	if events == nil {
		events = []sonicdb.KeyEvent{}
	}

	return json.Marshal(events)
}

func (r *Ring) Restore(data json.RawMessage) error {
	var events []sonicdb.KeyEvent
	if err := json.Unmarshal(data, &events); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	r.head = 0
	r.size = 0
	if c := len(r.buf); len(events) > c {
		events = events[len(events)-c:]
	}
	for _, ev := range events {
		r.pushLocked(ev)
	}
	return nil
}
