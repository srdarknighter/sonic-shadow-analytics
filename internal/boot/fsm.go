package boot

import (
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"
)

type FSM struct {
	mu        sync.RWMutex
	current   FSMState
	enteredAt time.Time
	log       *slog.Logger
}

func NewFSM(log *slog.Logger) *FSM {
	return &FSM{
		current:   StateInit,
		enteredAt: time.Now(),
		log:       log,
	}
}

func (f *FSM) Current() FSMState {
	f.mu.RLock()
	defer f.mu.Unlock()
	return f.current
}

func (f *FSM) TimeInState() time.Duration {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return time.Since(f.enteredAt)
}

func (f *FSM) Transition(next FSMState) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := validateTransition(f.current, next); err != nil {
		return err
	}

	prev := f.current
	f.current = next
	f.enteredAt = time.Now()

	f.log.Info("boot FSM transition",
		"from", prev.String(),
		"to", next.String())

	return nil
}

func (f *FSM) MustTransition(next FSMState) {
	if err := f.Transition(next); err != nil {
		panic(fmt.Sprintf("boot FSM MustTransition: %v", err))
	}
}

func (f *FSM) StatusJSON() map[string]any {
	f.mu.RLock()
	defer f.mu.Unlock()
	return map[string]any{
		"state":         f.current.String(),
		"time_in_state": time.Since(f.enteredAt).Seconds(),
	}
}

var allowed = map[FSMState][]FSMState{
	StateInit: {
		StateDetecting,
	},
	StateDetecting: {
		StateColdSync,
		StateFastCatchup,
		StateWarmRestore,
		StateError,
	},
	StateColdSync: {
		StateError,
		StateRunning,
	},
	StateFastCatchup: {
		StateColdSync,
		StateError,
		StateRunning,
	},
	StateWarmRestore: {
		StateColdSync,
		StateError,
		StateRunning,
	},
}

func validateTransition(from, to FSMState) error {
	targets, ok := allowed[from]
	if !ok {
		return fmt.Errorf("boot FSM: state %s has no outgoing edges", from)
	}

	if slices.Contains(targets, to) {
		return nil
	}
	return fmt.Errorf("boot FSM: illegal transition %s -> %s", from, to)
}
