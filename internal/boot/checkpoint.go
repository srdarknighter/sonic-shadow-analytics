package boot

import (
	"encoding/json"
	"fmt"
	"hash/crc32"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const CheckpointVersion = 1

type AnalyticsCheckpoint struct {
	Version  int
	SavedAt  time.Time
	BootType BootType

	RingBuffer json.RawMessage

	BloomFilter      []byte
	BloomWindowStart time.Time

	TopKState json.RawMessage

	CheckSum uint32
}

func (cp *AnalyticsCheckpoint) HasRingBuffer() bool {
	return len(cp.RingBuffer) > 0 && string(cp.RingBuffer) != "null"
}

func (cp *AnalyticsCheckpoint) HasBloomFilter() bool {
	return len(cp.BloomFilter) > 0
}

func (cp *AnalyticsCheckpoint) HasTopK() bool {
	return len(cp.TopKState) > 0 && string(cp.TopKState) != "null"
}

type CheckpointBuilder struct {
	cp AnalyticsCheckpoint
}

func NewCheckpointBuilder() *CheckpointBuilder {
	return &CheckpointBuilder{
		cp: AnalyticsCheckpoint{
			Version: CheckpointVersion,
			SavedAt: time.Now(),
		},
	}
}

func (b *CheckpointBuilder) WithBootType(t BootType) *CheckpointBuilder {
	b.cp.BootType = t
	return b
}

func (b *CheckpointBuilder) WithRingBuffer(data json.RawMessage) *CheckpointBuilder {
	b.cp.RingBuffer = data
	return b
}

func (b *CheckpointBuilder) WithBloomFilter(data []byte, windowStart time.Time) *CheckpointBuilder {
	b.cp.BloomFilter = data
	b.cp.BloomWindowStart = windowStart
	return b
}

func (b *CheckpointBuilder) WithTopK(data json.RawMessage) *CheckpointBuilder {
	b.cp.TopKState = data
	return b
}

func (b *CheckpointBuilder) Build() *AnalyticsCheckpoint {
	cp := b.cp
	return &cp
}

type CheckpointManager struct {
	path string
	mu   sync.Mutex
	log  *slog.Logger
}

func NewCheckpointManager(path string, log *slog.Logger) *CheckpointManager {
	return &CheckpointManager{path: path, log: log}
}

func (cm *CheckpointManager) Save(cp *AnalyticsCheckpoint) error {
	cm.mu.Lock()
	defer cm.mu.Unlock()

	cp.CheckSum = 0
	preimage, err := json.Marshal(cp)
	if err != nil {
		return fmt.Errorf("checkpoint save: marshal (pre-checksum): %w", err)
	}
	cp.CheckSum = crc32.ChecksumIEEE(preimage)

	final, err := json.Marshal(cp)
	if err != nil {
		return fmt.Errorf("checkpoint save: marshal (with checksum): %w", err)
	}

	dir := filepath.Dir(cm.path)
	tmp, err := os.CreateTemp(dir, ".shadow-checkpoint-*.json.tmp")
	if err != nil {
		return fmt.Errorf("checkpoint save: create temp file: %w", err)
	}
	tmpName := tmp.Name()

	if _, err := tmp.Write(final); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("checkpoint save: write: %w", err)
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("checkpoint save: fsync: %w", err)
	}
	_ = tmp.Close()

	if err := os.Rename(tmpName, cm.path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("checkpoint save: rename %s->%s: %w", tmpName, cm.path, err)
	}

	cm.log.Info("checkpoint saved",
		"path", cm.path,
		"size bytes", len(final),
		"boot_type", cp.BootType,
		"ring_buffer_present", cp.HasRingBuffer(),
		"bloom_present", cp.HasRingBuffer(),
		"topk_present", cp.HasTopK(),
		"checksum", fmt.Sprint("0x%08x", cp.CheckSum))

	return nil
}

func (cm *CheckpointManager) Load() (*AnalyticsCheckpoint, error) {
	data, err := os.ReadFile(cm.path)
	if os.IsNotExist(err) {
		cm.log.Info("no checkpoint file found", "path", cm.path)
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("checkpoint load: read: %s: %w", cm.path, err)
	}

	var cp AnalyticsCheckpoint
	if err := json.Unmarshal(data, &cp); err != nil {
		return nil, fmt.Errorf("checkpoint load: unmarshal: %w", err)
	}

	if cp.Version != CheckpointVersion {
		return nil, fmt.Errorf("checkpoint load: version mismatch (file=%d, code=%d); falling back to cold boot", cp.Version, CheckpointVersion)
	}

	savedChecksum := cp.CheckSum
	cp.CheckSum = 0

	raw, err := json.Marshal(cp)
	if err != nil {
		return nil, fmt.Errorf("checkpoint load: re-marshal for checksum: %w", err)
	}

	if computed := crc32.ChecksumIEEE(raw); computed != savedChecksum {
		return nil, fmt.Errorf("checkpoint load: checksum mismatch (saved=0x%08x, computed=0x%08x); file is corrupt", savedChecksum, computed)
	}

	cp.CheckSum = savedChecksum

	cm.log.Info("checkpoint loaded",
		"path", cm.path,
		"saved_at", cp.SavedAt,
		"age", time.Since(cp.SavedAt).Round(time.Second),
		"boot_type", cp.BootType,
		"ring_buffer_present", cp.HasRingBuffer(),
		"bloom_present", cp.HasBloomFilter(),
		"topk_present", cp.HasTopK())

	return &cp, nil
}

func (cm *CheckpointManager) Delete() error {
	if err := os.Remove(cm.path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("checkpoint delete %s: %w", cm.path, err)
	}
	cm.log.Info("checkpoint deleted", "path", cm.path)
	return nil
}

func (cm *CheckpointManager) Age() (time.Duration, bool) {
	info, err := os.Stat(cm.path)
	if err != nil {
		return 0, false
	}
	return time.Since(info.ModTime()), true
}
