package watcher

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sonic-net/sonic-shadow-analytics/pkg/sonicdb"
)

type WatchEntry struct {
	DBIndex     int
	TablePrefix string
}

type Watcher struct {
	replica   *redis.Client
	dbClients map[int]*redis.Client
	watches   []WatchEntry
	dropped   atomic.Uint64
	log       *slog.Logger
}

func New(client *redis.Client, dbClients map[int]*redis.Client, watches []WatchEntry, log *slog.Logger) *Watcher {
	return &Watcher{
		replica:   client,
		dbClients: dbClients,
		watches:   watches,
		log:       log,
	}
}

func (w *Watcher) Dropped() uint64 {
	return w.dropped.Load()
}

func (w *Watcher) Start(ctx context.Context, out chan<- sonicdb.KeyEvent) {
	const (
		baseDelay = 100 * time.Millisecond
		maxDelay  = 30 * time.Second
	)
	delay := baseDelay

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		connected, reconnect := w.subscribe(ctx, out)
		if !reconnect {
			return
		}

		if connected {
			delay = baseDelay
		}

		w.log.Warn("pubsub session ended, reconnecting",
			"delay", delay,
			"was_connected", connected)

		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}

		if !connected {
			delay = min(delay*2, maxDelay)
		}
	}
}

func (w *Watcher) subscribe(ctx context.Context, out chan<- sonicdb.KeyEvent) (connected, reconnect bool) {
	pubsub := w.replica.PSubscribe(ctx, "__keyevent@*__:*")
	defer pubsub.Close()

	if _, err := pubsub.Receive(ctx); err != nil {
		if ctx.Err() != nil {
			return false, false
		}
		w.log.Warn("pubsub subscription failed", "err", err)
		return false, true
	}

	ch := pubsub.Channel()
	for {
		select {
		case <-ctx.Done():
			return true, false
		case msg, ok := <-ch:
			if !ok {
				return true, true
			}
			w.handle(ctx, msg, out)
		}
	}
}

func (w *Watcher) handle(ctx context.Context, msg *redis.Message, out chan<- sonicdb.KeyEvent) {
	dbIndex, op, err := parseChannel(msg.Channel)
	if err != nil {
		w.log.Debug("unparseable channel name", "channel", msg.Channel, "err", err)
		return
	}

	table, keyField, err := parseKey(msg.Payload)
	if err != nil {
		w.log.Debug("unparseable key", "key", msg.Payload, "err", err)
		return
	}

	if !w.isWatched(dbIndex, table) {
		return
	}

	var fields map[string]string
	if op != "del" {
		client, ok := w.dbClients[dbIndex]
		if !ok {
			w.log.Warn("no db client for event", "db", dbIndex, "table", table)
			return
		}

		result, err := client.HGetAll(ctx, msg.Payload).Result()
		if err != nil || len(result) == 0 {
			return
		}
		fields = result
	}

	event := sonicdb.KeyEvent{
		DB:        dbIndex,
		Table:     table,
		KeyField:  keyField,
		Operation: op,
		Fields:    fields,
		Timestamp: time.Now(),
	}

	select {
	case out <- event:
	default:
		w.dropped.Add(1)
	}
}

func parseChannel(channel string) (db int, op string, err error) {
	atIdx := strings.Index(channel, "@")
	if atIdx < 0 {
		return 0, "", fmt.Errorf("missing '@' in channel %q", channel)
	}
	afterAt := channel[atIdx+1:]

	dunderIdx := strings.Index(afterAt, "__")
	if dunderIdx < 0 {
		return 0, "", fmt.Errorf("missing '__' after '@' in channel %q", channel)
	}
	dbStr := afterAt[:dunderIdx]

	db, err = strconv.Atoi(dbStr)
	if err != nil {
		return 0, "", fmt.Errorf("non-integer db index %q in channel %q", dbStr, channel)
	}

	colonIdx := strings.LastIndex(channel, ":")
	if colonIdx < 0 || colonIdx == len(channel)-1 {
		return 0, "", fmt.Errorf("missing operation after ':' in channel %q", channel)
	}
	op = channel[colonIdx+1:]
	return db, op, nil
}

func parseKey(key string) (table, keyField string, err error) {
	parts := strings.SplitN(key, "|", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("key %q is not in TABLE|field format", key)
	}
	return parts[0], parts[1], nil
}

func (w *Watcher) isWatched(dbIndex int, table string) bool {
	for _, e := range w.watches {
		if e.DBIndex == dbIndex && e.TablePrefix == table {
			return true
		}
	}
	return false
}
