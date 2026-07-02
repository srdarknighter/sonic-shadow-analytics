package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sonic-net/sonic-shadow-analytics/internal/alertmgr"
	"github.com/sonic-net/sonic-shadow-analytics/internal/boot"
	"github.com/sonic-net/sonic-shadow-analytics/internal/forensics"
	"github.com/sonic-net/sonic-shadow-analytics/internal/replica"
	"github.com/sonic-net/sonic-shadow-analytics/internal/watcher"
	"github.com/sonic-net/sonic-shadow-analytics/pkg/sonicdb"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "shadowd: fatal: %v\n", err)
		os.Exit(1)
	}
}

type Cfg struct {
	Boot        boot.Config
	ReplicaAddr string
	HTTPAddr    string

	RingCapacity    int
	BloomCapacity   uint
	BloomError      float64
	BloomWindow     time.Duration
	TopK            int
	decayFactor     float64
	minSurvive      float64
	EscalateAt      int64
	DecayInterval   time.Duration
	SaveInterval    time.Duration
	HealthInterval  time.Duration
	HealthLag       int
	EventChanBuffer int
	AlertChanBuffer int
}

func run() error {
	//Load config

	log := slog.New(slog.JSONHandler{os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}})

	log.Info("showdowd starting", "replica", Cfg.ReplicaAddr)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	ring := forensics.NewRing(Cfg.RingCapacity)
	classifier := forensics.NewClassifier(forensics.DefaultRules())
	incidents := forensics.NewIncidentBuilder(ring, forensics.DefaultThresholds())

	bloom := alertmgr.NewNoveltyDetector(Cfg.BloomCapacity, Cfg.BloomError, Cfg.BloomWindow)
	topk := alertmgr.NewHeavyHitterTracker(Cfg.decayFactor, Cfg.minSurvive)

	alertCh := make(chan alertmgr.ProcessedAlert, Cfg.AlertChanBuffer)
	pipeline := alertmgr.NewPipeline(alertmgr.PipelineConfig{
		Novelty:             bloom,
		HeavyHitter:         topk,
		EscalationThreshold: Cfg.EscalateAt,
		Out:                 alertCh,
		Logger:              log,
	})

	relpPollerConfig := replica.PollerConfig{
		Client: redis.NewClient(&redis.Options{
			Addr: Cfg.ReplicaAddr,
		}),
		Interval:            Cfg.HealthInterval,
		LagThresholdSeconds: Cfg.HealthLag,
	}
	health := replica.NewPoller(relpPollerConfig)
	go health.Start(ctx)

	eventCh := make(chan sonicdb.KeyEvent, cfg.EventChanBuffer)

	w := watcher.New(redis.NewClient(
		&redis.Options{
			Addr: Cfg.ReplicaAddr,
		}),
		make(map[int]*redis.Client),
		make([]watcher.WatchEntry, 0),
		log)

	cbs := boot.Callbacks{

		OnColdBoot: func(snapshots []sonicdb.KeyEvent) error {
			log.Info("cold boot: seeding ring buffer", "events", len(snapshots))
			ring.SeedFromSnapshots(snapshots)
			return nil
		},

		OnWarmRestore: func(cp *boot.AnalyticsCheckpoint) error {
			log.Info("warm restore", "saved_at", cp.SavedAt, "age", time.Since(cp.SavedAt).Round(time.Second))

			if cp.HasRingBuffer() {
				if err := ring.Restore(cp.RingBuffer); err != nil {
					log.Warn("ring restore failed; continuing empty", "err", err)
				}
			}

			if cp.HasBloomFilter() {
				if time.Since(cp.BloomWindowStart) < Cfg.BloomWindow {
					if err := bloom.UnmarshalBinary(cp.BloomFilter); err != nil {
						log.Warn("bloom restore failed; starting afresh", "err", err)
					} else {
						log.Info("bloom window expired; starting fresh")
					}
				}
			}

			if cp.HasTopK() {
				if err := topk.Restore(cp.TopKState); err != nil {
					log.Warn("heavy hitter restore failed; continuing", "err", err)
				}
			}
			return nil
		},

		OnFastCatchUp: func(cp *boot.AnalyticsCheckpoint) error {
			log.Info("fast catch-up: ring+topk restore, bloom cleared", "saved_at", cp.SavedAt)

			if cp.HasRingBuffer() {
				if err := ring.Restore(cp.RingBuffer); err != nil {
					log.Warn("ring restore failed; continuing empty", "err", err)
				}
			}

			if cp.HasTopK() {
				if err := topk.Restore(cp.TopKState); err != nil {
					log.Warn("heavy hitter restore failed; continuing", "err", err)
				}
			}
			return nil
		},

		OnRunning: func(bootType boot.BootType) error {
			log.Info("analytics plane live; starting watcher", "boot type", bootType)

			go func() {
				w.Start(ctx, eventCh)
				if ctx.Err() == nil {
					log.Error("watcher terminated unexpectedly")
				}
			}()

			return nil
		},
	}

	orch := boot.New(Cfg.Boot, cbs, log)
	if err := orch.Run(ctx); err != nil {
		return fmt.Errorf("boot sequence failed (state=%s): %w", orch.FSM().Current(), err)
	}

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-eventCh:
				if !ok {
					return
				}
				if interesting, sev := classifier.Classify(ev); interesting {
					ev.Severity = sev
					ring.Push(ev)
				}

				pipeline.Process(ev)
			}

		}
	}()

	//endpoint for gNMI or exporters for alerts
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case a, ok := <-alertCh:
				switch a.Decision {
				case alertmgr.Novel:
					log.Info("ALERT novel", "sig", a.Signature.String())
				case alertmgr.Escalate:
					log.Warn("ALERT escalated", "sig", a.Signature.String(), "count", a.Count)
				}
			}
		}
	}()

	doSave := func(reason string) {
		ringSnap, err := ring.Snapshot()
		if err != nil {
			log.Error("checkpoint aborted: ring snapshot", "err", err)
			return
		}

		bloomBytes, err := bloom.MarshalBinary()
		if err != nil {
			log.Error("checkpoint aborted: topk snapshot", "err", err)
			return
		}

		topkSnap, err := topk.Snapshot()
		if err != nil {
			log.Error("checkpoint aborted: topk snapshot", "err", err)
			return
		}

		cp := boot.NewCheckpointBuilder().
			WithBootType(boot.BootTypeWarm).
			WithRingBuffer(ringSnap).
			WithBloomFilter(bloomBytes, bloom.WindowStart()).
			WithTopK(topkSnap).
			Build()

		if err := orch.SaveCheckpoint(cp); err != nil {
			log.Error("checkpoint save failed", "reason", reason, "err", err)
			return
		}
		log.Debug("checkpoint saved", "reason", reason)
	}

	saveTicker := time.NewTicker(Cfg.SaveInterval)
	defer saveTicker.Stop()
	decaySticker := time.NewTicker(time.Duration(Cfg.decayFactor))
	defer decaySticker.Stop()

	for {
		select {
		case <-saveTicker.C:
			doSave("periodic")
		case <-decaySticker.C:
			topk.Decay()
		case <-ctx.Done():
			log.Info("shutdown signal received")
			doSave("shutdown")
			log.Info("shadowd stopped cleanly")
			return nil
		}
	}

}
