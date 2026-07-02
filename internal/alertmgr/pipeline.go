package alertmgr

import (
	"context"
	"log/slog"
	"sync/atomic"

	"github.com/sonic-net/sonic-shadow-analytics/pkg/sonicdb"
)

type AlertDecision int

const (
	Novel AlertDecision = iota
	Suppressed
	Escalate
)

func (d AlertDecision) String() string {
	switch d {
	case Novel:
		return "novel"
	case Suppressed:
		return "suppressed"
	case Escalate:
		return "escalate"
	default:
		return "unknown"
	}
}

func (d AlertDecision) MarshalJSON() ([]byte, error) {
	return []byte(`"` + d.String() + `"`), nil
}

type ProcessedAlert struct {
	Event     sonicdb.KeyEvent
	Signature AlertSignature
	Label     string
	Decision  AlertDecision
	Count     float64
}

type PipelineMetrics struct {
	Processed   int64
	Novel       int64
	Suppressed  int64
	Escalated   int64
	DroppedFull int64
}

type Pipeline struct {
	novelty             *NoveltyDetector
	heavyHitter         *HeavyHitterTracker
	escalationThreshold int64
	excludedFields      []string
	out                 chan<- ProcessedAlert
	log                 *slog.Logger

	processed   atomic.Int64
	novelCnt    atomic.Int64
	suppressed  atomic.Int64
	escalated   atomic.Int64
	droppedFull atomic.Int64
}

type PipelineConfig struct {
	Novelty             *NoveltyDetector
	HeavyHitter         *HeavyHitterTracker
	EscalationThreshold int64
	ExcludedFields      []string
	Out                 chan<- ProcessedAlert
	Logger              *slog.Logger
}

func NewPipeline(cfg PipelineConfig) *Pipeline {
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(discardWriter{}, nil))
	}

	return &Pipeline{
		novelty:             cfg.Novelty,
		heavyHitter:         cfg.HeavyHitter,
		escalationThreshold: cfg.EscalationThreshold,
		excludedFields:      cfg.ExcludedFields,
		out:                 cfg.Out,
		log:                 log,
	}
}

func (p *Pipeline) Metrics() PipelineMetrics {
	return PipelineMetrics{
		Processed:   p.processed.Load(),
		Novel:       p.novelCnt.Load(),
		Suppressed:  p.suppressed.Load(),
		Escalated:   p.escalated.Load(),
		DroppedFull: p.droppedFull.Load(),
	}
}

func (p *Pipeline) Process(ev sonicdb.KeyEvent) {
	sigs := SignaturesFromEvent(ev, p.excludedFields)
	if len(sigs) == 0 {
		return
	}

	for _, sig := range sigs {
		p.processed.Add(1)

		p.heavyHitter.Record(sig)
		count := p.heavyHitter.CountOf(sig)

		var decision AlertDecision
		switch {
		case p.novelty.IsNovel(sig.Hash()):
			decision = Novel
		case p.heavyHitter.ShouldEscalate(sig, p.escalationThreshold):
			decision = Escalate
			p.escalated.Add(1)
		default:
			decision = Suppressed
			p.suppressed.Add(1)
		}

		alert := ProcessedAlert{
			Event: ev,
			Signature: sig,
			Label: sig.String(),
			Decision: decision,
			Count: count,
		}

		select {
		case p.out <- alert:
		default:
			p.droppedFull.Add(1)
		}
	}
}

func (p *Pipeline) Run(ctx context.Context, in <-chan sonicdb.KeyEvent) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-in:
			if !ok {
				return
			}
			p.Process(ev)
		}
	}
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) {
	return len(p), nil
}
