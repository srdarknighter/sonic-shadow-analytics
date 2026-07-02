package boot

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/redis/go-redis/v9"
	"github.com/sonic-net/sonic-shadow-analytics/pkg/sonicdb"
)

type Orchestrator struct {
	cfg           Config
	cbs           Callbacks
	fsm           *FSM
	detector      *Detector
	scanner       *Scanner
	checkpointMgr *CheckpointManager
	log           *slog.Logger
}

func New(cfg Config, cbs Callbacks, log *slog.Logger) *Orchestrator {

	if cfg.MaxCheckpointAge == 0 {
		cfg.MaxCheckpointAge = 10 * 60 * 1e9
	}

	if cfg.ScanCount == 0 {
		cfg.ScanCount = 100
	}

	if cfg.ScanBatchSize == 0 {
		cfg.ScanBatchSize = 50
	}

	replicaOpts := &redis.Options{
		Addr:     cfg.ReplicaAddr,
		Password: cfg.ReplicaPassword,
	}

	scanCfg := DefaultScanConfig()
	scanCfg.ScanCount = cfg.ScanCount
	scanCfg.BatchSize = cfg.ScanBatchSize

	return &Orchestrator{
		cfg:           cfg,
		cbs:           cbs,
		fsm:           NewFSM(log),
		detector:      NewDetector(replicaOpts, cfg.CheckpointPath, cfg.MaxCheckpointAge, log),
		checkpointMgr: NewCheckpointManager(cfg.CheckpointPath, log),
		scanner:       NewScanner(replicaOpts, scanCfg, log),
		log:           log,
	}
}

func (o *Orchestrator) Run(ctx context.Context) error {
	o.log.Info("boot sequence starting", "replica", o.cfg.ReplicaAddr)

	if o.fsm.current != StateInit {
		return fmt.Errorf("boot detect: wrong boot state: State init")
	}

	o.fsm.MustTransition(StateDetecting)

	bctx, err := o.detector.Detect(ctx)
	o.detector.Close()

	if err != nil {
		o.fsm.MustTransition(StateError)
		return fmt.Errorf("boot detect: %w", err)
	}

	switch bctx.Type {
	case BootTypeCold:
		if err := o.doColdBoot(ctx, bctx); err != nil {
			o.fsm.MustTransition(StateError)
			return err
		}

	case BootTypeWarm:
		if err := o.doWarmRestore(ctx, bctx); err != nil {
			o.log.Warn("warm restore failed; falling back to cold boot", "err", err)
			if err2 := o.doColdBoot(ctx, bctx); err2 != nil {
				o.fsm.MustTransition(StateError)
				return fmt.Errorf("cold boot fallback: %w", err2)
			}
		}

	case BootTypeFast:
		if err := o.doFastCatchUp(ctx, bctx); err != nil {
			o.log.Warn("fast catch-up failed; falling back to cold boot", "err", err)
			if err2 := o.doColdBoot(ctx, bctx); err2 != nil {
				o.fsm.MustTransition(StateError)
				return fmt.Errorf("cold boot fallback: %w", err2)
			}
		}

	default:
		o.log.Warn("unknown boot type; defaulting to cold", "type", bctx.Type)
		if err := o.doColdBoot(ctx, bctx); err != nil {
			o.fsm.MustTransition(StateError)
			return err
		}
	}

	if o.cbs.OnRunning != nil {
		if err := o.cbs.OnRunning(bctx.Type); err != nil {
			o.fsm.MustTransition(StateError)
			return fmt.Errorf("OnRunning callback: %w", err)
		}
	}

	o.log.Info("boot sequence complete", "boot_type", bctx.Type, "state", o.fsm.Current())
	return nil
}

func (o *Orchestrator) SaveCheckpoint(cp *AnalyticsCheckpoint) error {
	return o.checkpointMgr.Save(cp)
}

func (o *Orchestrator) FSM() *FSM { return o.fsm }

func (o *Orchestrator) doColdBoot(ctx context.Context, bctx *BootContext) error {
	if err := o.fsm.Transition(StateColdSync); err != nil {
		return err
	}

	if err := o.checkpointMgr.Delete(); err != nil {
		o.log.Warn("could no delete stale checkpoint", "err", err)
	}

	o.log.Info("cold boot scan starting")

	snapshots := make([]sonicdb.KeyEvent, 0, 4096)
	ch := make(chan sonicdb.KeyEvent, 512)

	errCh := make(chan error, 1)
	go func() {
		errCh <- o.scanner.Scan(ctx, ch)
	}()

	for ev := range ch {
		snapshots = append(snapshots, ev)
	}

	if err := <-errCh; err != nil {
		return fmt.Errorf("cold-boot scan: %w", err)
	}

	o.log.Info("cold-boot scan complete", "snapshots", len(snapshots))

	if o.cbs.OnColdBoot != nil {
		if err := o.cbs.OnColdBoot(snapshots); err != nil {
			return fmt.Errorf("OnColdBoot callback: %w", err)
		}
	}

	return o.fsm.Transition(StateRunning)
}

func (o *Orchestrator) doWarmRestore(ctx context.Context, bctx *BootContext) error {
	if err := o.fsm.Transition(StateWarmRestore); err != nil {
		return err
	}

	o.log.Info("warm restore: loading checkpoint")

	cp, err := o.checkpointMgr.Load()
	if err != nil {
		return fmt.Errorf("warm restore: checkpoint load: %w", err)
	}

	if cp == nil {
		return fmt.Errorf("warm restore: no checkpoint found at %s", o.cfg.CheckpointPath)
	}

	if o.cbs.OnWarmRestore != nil {
		if err := o.cbs.OnWarmRestore(cp); err != nil {
			return fmt.Errorf("warm restore: OnWarmRestore callback: %w", err)
		}
	}

	o.log.Info("warm restore complete", "checkpoint_age", bctx.CheckpointAge.Round(1e9))
	return o.fsm.Transition(StateRunning)
}

func (o *Orchestrator) doFastCatchUp(ctx context.Context, bctx *BootContext) error {
	if err := o.fsm.Transition(StateFastCatchup); err != nil {
		return err
	}

	o.log.Info("fast catch-up: loading checkpoint (blind window accepted)")
	cp, err := o.checkpointMgr.Load()
	if err != nil {
		return fmt.Errorf("fast catch-up: checkpoint load: %w", err)
	}
	if cp == nil {
		return fmt.Errorf("fast catch-up: no checkpoint found at %s", o.cfg.CheckpointPath)
	}

	if o.cbs.OnFastCatchUp != nil {
		if err := o.cbs.OnFastCatchUp(cp); err != nil {
			return fmt.Errorf("fast catch-up: OnFastCatchUp callback: %w", err)
		}
	}

	o.log.Info("fast catch-up complete")
	return o.fsm.Transition(StateRunning)
}
