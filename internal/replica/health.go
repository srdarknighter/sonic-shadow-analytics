package replica

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

type ReplicaInfo struct {
	Role              string
	MasterLinkUp      bool
	LastIOAgoSeconds  int
	MasterReplOffset  int64
	ReplicaReplOffset int64
}

func ParseReplicationInfo(raw string) ReplicaInfo {
	info := ReplicaInfo{LastIOAgoSeconds: -1}

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}

		switch key {
		case "role":
			info.Role = value
		case "master_link_status":
			info.MasterLinkUp = value == "up"
		case "master_last_io_seconds_ago":
			if n, err := strconv.Atoi(value); err == nil {
				info.LastIOAgoSeconds = n
			}
		case "master_repl_offset":
			if n, err := strconv.ParseInt(value, 10, 64); err == nil {
				info.MasterReplOffset = n
			}
		case "slave_repl_offset":
			if n, err := strconv.ParseInt(value, 10, 64); err == nil {
				info.ReplicaReplOffset = n
			}
		case "slave_read_repl_offset":
			if info.ReplicaReplOffset == 0 {
				if n, err := strconv.ParseInt(value, 10, 64); err == nil {
					info.ReplicaReplOffset = n
				}
			}
		}
	}
	return info
}

type ReplicaHealth struct {
	MasterReplOffset  int64
	ReplicaReplOffset int64
	LagBytes          int64
	LastIOAgoSeconds  int
	MasterLinkUp      bool
	Connected         bool
	LastChecked       time.Time
}

const (
	defaultInterval            = 5 * time.Second
	defaultLagThresholdSeconds = 30
)

type PollerConfig struct {
	Client              *redis.Client
	Interval            time.Duration
	LagThresholdSeconds int
}

type Poller struct {
	client              *redis.Client
	interval            time.Duration
	lagThresholdSeconds int
	mu                  sync.RWMutex
	health              ReplicaHealth
}

func NewPoller(cfg PollerConfig) *Poller {
	if cfg.Client == nil {
		panic("replica: NewPoller requires a non-nil Client")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = defaultInterval
	}
	if cfg.LagThresholdSeconds <= 0 {
		cfg.LagThresholdSeconds = defaultLagThresholdSeconds
	}

	return &Poller{
		client:              cfg.Client,
		interval:            cfg.Interval,
		lagThresholdSeconds: cfg.LagThresholdSeconds,
		health:              ReplicaHealth{Connected: false, LastIOAgoSeconds: -1},
	}
}

func (p *Poller) Start(ctx context.Context) {
	p.pollOnce(ctx)

	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.pollOnce(ctx)
		}
	}
}

func (p *Poller) pollOnce(ctx context.Context) {
	pollCtx, cancel := context.WithTimeout(ctx, p.interval)
	defer cancel()

	raw, err := p.client.Info(pollCtx, "replication").Result()
	if err != nil {
		p.store(ReplicaHealth{
			Connected:        false,
			MasterLinkUp:     false,
			LastIOAgoSeconds: -1,
			LastChecked:      time.Now(),
		})
		return
	}

	info := ParseReplicationInfo(raw)

	lag := info.MasterReplOffset - info.ReplicaReplOffset
	if lag < 0 {
		lag = 0
	}

	p.store(ReplicaHealth{
		MasterReplOffset:  info.MasterReplOffset,
		ReplicaReplOffset: info.ReplicaReplOffset,
		LagBytes:          lag,
		LastIOAgoSeconds:  info.LastIOAgoSeconds,
		MasterLinkUp:      info.MasterLinkUp,
		Connected:         true,
		LastChecked:       time.Now(),
	})
}

func (p *Poller) store(h ReplicaHealth) {
	p.mu.Lock()
	p.health = h
	p.mu.Unlock()
}

func (p *Poller) Current() ReplicaHealth {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.health
}

func (p *Poller) Healthy() bool {
	h := p.Current()
	switch {
	case !h.Connected:
		return false
	case !h.MasterLinkUp:
		return false
	case h.LastIOAgoSeconds < 0:
		return false
	case h.LastIOAgoSeconds > p.lagThresholdSeconds:
		return false
	default:
		return true
	}
}
