package boot

import (
	"time"

	"github.com/sonic-net/sonic-shadow-analytics/pkg/sonicdb"
)

type BootType int

const (
	BootTypeUnknown BootType = iota
	BootTypeCold
	BootTypeWarm
	BootTypeFast
)

func (b BootType) String() string {
	switch b {
	case BootTypeCold:
		return "cold"
	case BootTypeFast:
		return "fast"
	case BootTypeWarm:
		return "warm"
	default:
		return "unknown"
	}
}

type FSMState int

const (
	StateInit FSMState = iota
	StateDetecting
	StateColdSync
	StateWarmRestore
	StateFastCatchup
	StateRunning
	StateError
)

func (f FSMState) String() string {
	switch f {
	case StateInit:
		return "init"
	case StateDetecting:
		return "detecting"
	case StateColdSync:
		return "coldsync"
	case StateWarmRestore:
		return "warmrestore"
	case StateFastCatchup:
		return "fastcatchup"
	case StateRunning:
		return "running"
	case StateError:
		return "error"
	default:
		return "unknown"
	}
}

type ReplicaInfo struct {
	Role                 string
	MasterLinkStatus     string
	MasterSyncInProgress bool
	MasterReplOffset     int64
	ReplicaReplOffset    int64
	MasterLastIOSeconds  int
}

func (r ReplicaInfo) OffsetDelta() int64 {
	delta := r.MasterReplOffset - r.ReplicaReplOffset
	if delta < 0 {
		return 0
	}
	return delta
}

type WarmRestartInfo struct {
	Found        bool
	Enabled      bool
	RestoreCount int
	State        string
}

type RebootCause struct {
	Found     bool
	Cause     string
	Timestamp string
}

func (r RebootCause) IsWarm() bool {
	return r.Cause == "warm-reboot"
}

func (r RebootCause) IsFast() bool {
	return r.Cause == "fast-reboot"
}

type BootContext struct {
	Type            BootType
	ReplicaInfo     ReplicaInfo
	WarmRestart     WarmRestartInfo
	RebootCause     RebootCause
	CheckpointFound bool
	CheckpointAge   time.Duration
	MaxStaleAge     time.Duration
	DetectedAt      time.Time
}

func (b *BootContext) IsCheckpointUsable() bool {
	return b.CheckpointFound && b.CheckpointAge < b.MaxStaleAge
}

type Config struct {
	ReplicaAddr      string
	ReplicaPassword  string
	CheckpointPath   string
	MaxCheckpointAge time.Duration
	ScanCount        int64
	ScanBatchSize    int
}

// not done
type Callbacks struct {
	OnColdBoot    func(snapshots []sonicdb.KeyEvent) error
	OnWarmRestore func(cp *AnalyticsCheckpoint) error
	OnFastCatchUp func(cp *AnalyticsCheckpoint) error
	OnRunning     func(bootType BootType) error
}
