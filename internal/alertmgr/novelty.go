package alertmgr

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/bits-and-blooms/bloom/v3"
)

const noveltyHeaderMagic uint32 = 0x534E5631

type NoveltyDetector struct {
	mu             sync.RWMutex
	filter         *bloom.BloomFilter
	windowStart    time.Time
	windowDuration time.Duration
	capacity       uint
	errorRate      float64
}

func NewNoveltyDetector(capacity uint, errorRate float64, windowDuration time.Duration) *NoveltyDetector {
	return &NoveltyDetector{
		filter:         bloom.NewWithEstimates(capacity, errorRate),
		windowStart:    time.Now(),
		windowDuration: windowDuration,
		capacity:       capacity,
		errorRate:      errorRate,
	}
}

func (n *NoveltyDetector) IsNovel(hash uint64) bool {
	n.mu.Lock()
	defer n.mu.Unlock()

	if time.Since(n.windowStart) >= n.windowDuration {
		n.filter.ClearAll()
		n.windowStart = time.Now()
	}

	key := hashToBytes(hash)

	alreadyPresent := n.filter.TestAndAdd(key)
	return !alreadyPresent
}

func (n *NoveltyDetector) WindowStart() time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.windowStart
}

func (n *NoveltyDetector) WindowDuration() time.Duration {
	return n.windowDuration
}

func (n *NoveltyDetector) MarshalBinary() ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	filterBytes, err := n.filter.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("novelty: marshal filter: %w", err)
	}

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.BigEndian, noveltyHeaderMagic); err != nil {
		return nil, err
	}
	if err := binary.Write(&buf, binary.BigEndian, uint32(n.capacity)); err != nil {
		return nil, err
	}
	if err := binary.Write(&buf, binary.BigEndian, n.errorRate); err != nil {
		return nil, err
	}
	if err := binary.Write(&buf, binary.BigEndian, n.windowStart.UnixNano()); err != nil {
		return nil, err
	}

	buf.Write(filterBytes)
	return buf.Bytes(), nil
}

func (n *NoveltyDetector) UnmarshalBinary(data []byte) error {
	n.mu.Lock()
	defer n.mu.Unlock()

	if len(data) < 24 {
		return errors.New("novelty: blob too short")
	}
	buf := bytes.NewReader(data)

	var magic uint32
	if err := binary.Read(buf, binary.BigEndian, &magic); err != nil {
		return err
	}
	if magic != noveltyHeaderMagic {
		return fmt.Errorf("novelty: bad magic %x", magic)
	}

	var capacity uint32
	if err := binary.Read(buf, binary.BigEndian, &capacity); err != nil {
		return err
	}
	var errorRate float64
	if err := binary.Read(buf, binary.BigEndian, &errorRate); err != nil {
		return err
	}
	if uint(capacity) != n.capacity || errorRate != n.errorRate {
		return fmt.Errorf("novelty: config mismatch (cap=%d/%d, fp=%g/%g)",
			capacity, n.capacity, errorRate, n.errorRate)
	}

	var startNanos int64
	if err := binary.Read(buf, binary.BigEndian, &startNanos); err != nil {
		return err
	}

	remainder := make([]byte, buf.Len())
	if _, err := buf.Read(remainder); err != nil {
		return err
	}

	restored := bloom.NewWithEstimates(n.capacity, n.errorRate)
	if err := restored.UnmarshalBinary(remainder); err != nil {
		return fmt.Errorf("novelty: unmarshal filter: %w", err)
	}

	n.filter = restored
	n.windowStart = time.Unix(0, startNanos)
	return nil
}

func hashToBytes(h uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, h)
	return b
}
