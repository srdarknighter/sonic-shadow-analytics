package boot

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	warmRestartTable       = "WARM_RESTART_TABLE"
	warmRestartEnableTable = "WARM_RESTART_ENABLE_TABLE"
	warmRestartSystemKey   = "system"
	rebootCauseTable       = "REBOOT_CAUSE"

	rebootCauseWarm = "warm-reboot"
	rebootCauseFast = "fast-reboot"

	maxMasterIOSeconds = 30
)

type Detector struct {
	replicaClient    *redis.Client
	stateDBClient    *redis.Client
	checkpointPath   string
	maxCheckpointAge time.Duration
	log              *slog.Logger
}

func NewDetector(baseOpts *redis.Options, checkpointPath string, maxAge time.Duration, log *slog.Logger) *Detector {

	clone := func(db int) *redis.Client {
		o := *baseOpts
		o.DB = db
		return redis.NewClient(&o)
	}

	return &Detector{
		replicaClient:    clone(0),
		stateDBClient:    clone(6),
		checkpointPath:   checkpointPath,
		maxCheckpointAge: maxAge,
		log:              log,
	}
}

func (d *Detector) Close() {
	d.replicaClient.Close()
	d.stateDBClient.Close()
}

func (d *Detector) Detect(ctx context.Context) (*BootContext, error) {
	bctx := &BootContext{
		DetectedAt:  time.Now(),
		MaxStaleAge: d.maxCheckpointAge,
	}

	ri, err := d.probeReplica(ctx)
	if err != nil {
		return nil, fmt.Errorf("replica probe: %w", err)
	}

	bctx.ReplicaInfo = ri
	d.log.Info("replica probe",
		"link", ri.MasterLinkStatus,
		"sync_in_progress", ri.MasterSyncInProgress,
		"offset_delta", ri.OffsetDelta(),
		"last_io_s", ri.MasterLastIOSeconds)

	wr, err := d.probeWarmRestart(ctx)
	if err != nil {
		d.log.Warn("Warm-restart probe failed, cold boot assumed:", err)
	}

	bctx.WarmRestart = wr
	d.log.Info("warm-restart-probe",
		"found", wr.Found,
		"state", wr.State,
		"restore_count", wr.RestoreCount)

	rc, err := d.probeRebootCause(ctx)
	if err != nil {
		d.log.Warn("reboot-cause probe failed", err)
	}
	bctx.RebootCause = rc
	d.log.Info("reboot-cause probe",
		"found", rc.Found,
		"cause", rc.Cause,
		"ts", rc.Timestamp)

	age, found := d.probeCheckpoint()
	bctx.CheckpointFound = found
	bctx.CheckpointAge = age

	d.log.Info("checkpoint probe",
		"found", found,
		"age", age.Round(time.Second),
		"max_age", d.maxCheckpointAge)

	bctx.Type = d.classify(bctx)
	d.log.Info("boot type determined", "type", bctx.Type)
	return bctx, nil
}

func (d *Detector) probeReplica(ctx context.Context) (ReplicaInfo, error) {
	raw, err := d.replicaClient.Info(ctx, "replication").Result()
	if err != nil {
		return ReplicaInfo{}, fmt.Errorf("INFO Replication: %w", err)
	}
	return parseReplicationInfo(raw), nil
}

func (d *Detector) probeCheckpoint() (age time.Duration, found bool) {
	info, err := os.Stat(d.checkpointPath)
	if err != nil {
		return 0, false
	}
	return time.Since(info.ModTime()), true
}

func (d *Detector) probeWarmRestart(ctx context.Context) (WarmRestartInfo, error) {
	wi := WarmRestartInfo{}

	enableKey := warmRestartEnableTable + "|" + warmRestartSystemKey
	enableFields, err := d.stateDBClient.HGetAll(ctx, enableKey).Result()
	if err != nil && err != redis.Nil {
		return wi, fmt.Errorf("CONFIG_DB HGETALL %s:%w", enableKey, err)
	}

	wi.Enabled = enableFields["enable"] == "true"

	stateKey := warmRestartTable + "|" + warmRestartSystemKey
	stateFields, err := d.stateDBClient.HGetAll(ctx, stateKey).Result()
	if err != nil && err != redis.Nil {
		return wi, fmt.Errorf("STATE_DB HGETALL %s:%w", stateKey, err)
	}

	if len(stateFields) > 0 {
		wi.Found = true
		wi.State = stateFields["state"]
		if rc, e := strconv.Atoi(stateFields["restore"]); e == nil {
			wi.RestoreCount = rc
		}
	}
	return wi, nil
}

func (d *Detector) probeRebootCause(ctx context.Context) (RebootCause, error) {
	rc := RebootCause{}

	var cursor uint64
	var latestKey, latestCause string

	for {
		keys, nextCursor, err := d.stateDBClient.Scan(ctx, cursor, rebootCauseTable+"|*", 50).Result()
		if err != nil {
			return rc, fmt.Errorf("SCAN REBOOT_CAUSE: %w", err)
		}

		for _, k := range keys {
			if k > latestKey {
				latestKey = k
			}
		}
		cursor = nextCursor
		if cursor == 0 {
			break
		}
	}

	if latestKey == "" {
		return rc, nil
	}

	fields, err := d.stateDBClient.HGetAll(ctx, latestKey).Result()
	if err != nil && err != redis.Nil {
		return rc, fmt.Errorf("HGETALL %s:%w", latestKey, err)
	}

	if len(fields) > 0 {
		rc.Found = true
		rc.Cause = fields["cause"]
		_, ts, _ := strings.Cut(latestKey, "|")
		rc.Timestamp = ts
		latestCause = rc.Cause
	}

	d.log.Debug("reboot cause", "key", latestKey, "cause", latestCause)
	return rc, nil
}

func (d *Detector) classify(bctx *BootContext) BootType {
	ri := bctx.ReplicaInfo
	wr := bctx.WarmRestart
	rc := bctx.RebootCause

	if ri.MasterLinkStatus == "down" {
		d.log.Info("cold boot: replica link to master is down")
		return BootTypeCold
	}

	if ri.MasterSyncInProgress {
		d.log.Info("cold boot: full RESYNC in progress")
		return BootTypeCold
	}

	if ri.MasterLastIOSeconds > maxMasterIOSeconds {
		d.log.Info("cold boot: master IO stale",
			"last_io_s", ri.MasterLastIOSeconds,
			"threshold_s", maxMasterIOSeconds)
		return BootTypeCold
	}

	if rc.IsWarm() && wr.Enabled && bctx.IsCheckpointUsable() {
		return BootTypeWarm
	}

	if rc.IsFast() && bctx.IsCheckpointUsable() {
		return BootTypeFast
	}

	d.log.Info("cold boot: no warm/fast signal or usable checkpoint",
		"reboot_cause", rc.Cause,
		"warm_enabled", wr.Enabled,
		"checkpoint_found", bctx.CheckpointFound,
		"checkpoint_age", bctx.CheckpointAge.Round(time.Second))

	return BootTypeCold
}

func parseReplicationInfo(raw string) ReplicaInfo {
	ri := ReplicaInfo{}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)

		switch k {
		case "role":
			ri.Role = v
		case "master_link_status":
			ri.MasterLinkStatus = v
		case "master_sync_in_progress":
			ri.MasterSyncInProgress = v == "1"
		case "master_repl_offset":
			ri.MasterReplOffset, _ = strconv.ParseInt(v, 10, 64)
		case "master_last_io_seconds_ago":
			ri.MasterLastIOSeconds, _ = strconv.Atoi(v)
		}
	}
	return ri
}
