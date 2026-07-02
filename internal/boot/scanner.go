package boot

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sonic-net/sonic-shadow-analytics/pkg/sonicdb"
)

type ScanConfig struct {
	DBTables  map[int][]string
	ScanCount int64
	BatchSize int
}

func DefaultScanConfig() ScanConfig {
	return ScanConfig{
		DBTables: map[int][]string{
			sonicdb.StateDB: {
				"PORT_TABLE",
				"LAG_TABLE",
				"LAG_MEMBER_TABLE",
				"VLAN_TABLE",
				"VLAN_MEMBER_TABLE",
				"BGP_NEIGHBOR_TABLE",
				"INTERFACE_TABLE",
				"MIRROR_SESSION_TABLE",
				"WARM_RESTART_TABLE",
			},
			sonicdb.ApplDB: {
				"ROUTE_TABLE",
				"NEIGH_TABLE",
				"INTF_TABLE",
				"LAG_TABLE",
			},
		},
		ScanCount: 100,
		BatchSize: 50,
	}
}

type Scanner struct {
	replicaBaseOpts *redis.Options
	cfg             ScanConfig
	log             *slog.Logger
}

func NewScanner(replicaBaseOpts *redis.Options, cfg ScanConfig, log *slog.Logger) *Scanner {
	return &Scanner{
		replicaBaseOpts: replicaBaseOpts,
		cfg:             cfg,
		log:             log,
	}
}

func (s *Scanner) Scan(ctx context.Context, out chan<- sonicdb.KeyEvent) error {

	total := 0
	for db, prefixes := range s.cfg.DBTables {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		client := s.newClient(db)
		n, err := s.scanDB(ctx, client, db, prefixes, out)
		client.Close()
		if err != nil {
			return fmt.Errorf("scan DB %s (idx %d): %w", sonicdb.DBName(db), db, err)
		}
		total += n
		s.log.Info("DB Scan complete")
	}
	return nil
}

func (s *Scanner) newClient(db int) *redis.Client {
	opts := *s.replicaBaseOpts
	opts.DB = db
	return redis.NewClient(&opts)
}

func (s *Scanner) scanDB(
	ctx context.Context,
	client *redis.Client,
	db int,
	prefixes []string,
	out chan<- sonicdb.KeyEvent,
) (int, error) {
	emitted := 0
	var cursor uint64

	for {
		keys, nextCursor, err := client.Scan(ctx, cursor, "*", s.cfg.ScanCount).Result()
		if err != nil {
			return emitted, fmt.Errorf("SCAN cursor=%d: %w", cursor, err)
		}
		filtered := filterByTablePrefixes(keys, prefixes)

		n, err := s.hgetallBatch(ctx, client, db, filtered, out)
		if err != nil {
			return emitted, err
		}
		emitted += n

		cursor = nextCursor
		if cursor == 0 {
			break
		}

		select {
		case <-ctx.Done():
			return emitted, ctx.Err()
		default:
		}
	}
	return emitted, nil
}

func (s *Scanner) hgetallBatch(
	ctx context.Context,
	client *redis.Client,
	db int,
	keys []string,
	out chan<- sonicdb.KeyEvent,
) (int, error) {
	if len(keys) == 0 {
		return 0, nil
	}

	emitted := 0
	batchSize := s.cfg.BatchSize
	now := time.Now()

	for i := 0; i < len(keys); i += batchSize {
		end := i + batchSize
		if end > len(keys) {
			end = len(keys)
		}
		batch := keys[i:end]

		pipe := client.Pipeline()
		cmds := make([]*redis.MapStringStringCmd, len(batch))

		for idx, k := range batch {
			cmds[idx] = pipe.HGetAll(ctx, k)
		}

		if _, err := pipe.Exec(ctx); err != nil && err != redis.Nil {
			return emitted, fmt.Errorf("pipeline Exec: %w", err)
		}

		for j, k := range batch {
			fields, err := cmds[j].Result()
			if err != nil || len(fields) == 0 {
				continue
			}

			table, keyField := splitSONiCKey(k)
			ev := sonicdb.KeyEvent{
				DB:        db,
				Table:     table,
				KeyField:  keyField,
				Operation: "snapshot",
				Fields:    fields,
				Timestamp: now,
			}

			select {
			case out <- ev:
				emitted++
			case <-ctx.Done():
				return emitted, ctx.Err()
			}
		}
	}
	return emitted, nil
}

func filterByTablePrefixes(keys []string, prefixes []string) []string {
	if len(prefixes) == 0 {
		return keys
	}

	out := keys[:0]
	for _, k := range keys {
		for _, p := range prefixes {
			if strings.HasPrefix(k, p+"|") {
				out = append(out, k)
				break
			}
		}
	}

	return out
}

func splitSONiCKey(key string) (table, keyField string) {
	idx := strings.IndexByte(key, '|')
	if idx < 0 {
		return key, ""
	}
	return key[:idx], key[idx+1:]
}
