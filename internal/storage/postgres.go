package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tensorGT/verdict/internal/domain"
)

// PostgresStore implements domain.Store with Primary (PgBouncer) writes + Read Replica reads.
type PostgresStore struct {
	writePool *pgxpool.Pool
	readPool  *pgxpool.Pool
}

// NewPostgresStore connects to primary (writes/outbox) and read replica (analytics/lookups).
func NewPostgresStore(ctx context.Context, writeURL, readURL string) (*PostgresStore, error) {
	wCfg, err := pgxpool.ParseConfig(writeURL)
	if err != nil {
		return nil, fmt.Errorf("parse write db url: %w", err)
	}
	// PgBouncer transaction-pooling compatibility.
	wCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol

	writePool, err := pgxpool.NewWithConfig(ctx, wCfg)
	if err != nil {
		return nil, fmt.Errorf("connect write db: %w", err)
	}
	if err := writePool.Ping(ctx); err != nil {
		writePool.Close()
		return nil, fmt.Errorf("ping write db: %w", err)
	}

	readPool := writePool
	if readURL != "" && readURL != writeURL {
		rCfg, err := pgxpool.ParseConfig(readURL)
		if err != nil {
			writePool.Close()
			return nil, fmt.Errorf("parse read db url: %w", err)
		}
		rCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
		rp, err := pgxpool.NewWithConfig(ctx, rCfg)
		if err != nil {
			writePool.Close()
			return nil, fmt.Errorf("connect read db: %w", err)
		}
		readPool = rp
	}

	return &PostgresStore{writePool: writePool, readPool: readPool}, nil
}

func (p *PostgresStore) UpsertVisitor(ctx context.Context, v domain.Visitor) (domain.Visitor, error) {
	now := time.Now().UTC()
	var out domain.Visitor
	var sim int64
	err := p.writePool.QueryRow(ctx, `
		INSERT INTO visitors (id, hardware_hash, simhash, persistent_id, gpu_renderer, platform, first_seen_at, last_seen_at, total_visits, trials_claimed)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, 0)
		ON CONFLICT (id) DO UPDATE SET
			last_seen_at = EXCLUDED.last_seen_at,
			total_visits = visitors.total_visits + 1,
			persistent_id = CASE WHEN EXCLUDED.persistent_id <> '' THEN EXCLUDED.persistent_id ELSE visitors.persistent_id END
		RETURNING id, hardware_hash, simhash, persistent_id, gpu_renderer, platform, first_seen_at, last_seen_at, total_visits, trials_claimed`,
		v.ID, v.HardwareHash, int64(v.SimHash), v.PersistentID, v.GPURenderer, v.Platform, now, now,
	).Scan(&out.ID, &out.HardwareHash, &sim, &out.PersistentID, &out.GPURenderer, &out.Platform,
		&out.FirstSeenAt, &out.LastSeenAt, &out.TotalVisits, &out.TrialsClaimed)
	out.SimHash = uint64(sim)
	return out, err
}

func (p *PostgresStore) GetVisitorByID(ctx context.Context, visitorID string) (*domain.Visitor, error) {
	row := p.readPool.QueryRow(ctx, `
		SELECT id, hardware_hash, simhash, persistent_id, gpu_renderer, platform, first_seen_at, last_seen_at, total_visits, trials_claimed
		FROM visitors WHERE id = $1`, visitorID)
	return scanPGVisitor(row)
}

func (p *PostgresStore) FindVisitorByPersistentID(ctx context.Context, persistentID string) (*domain.Visitor, error) {
	if persistentID == "" {
		return nil, nil
	}
	row := p.readPool.QueryRow(ctx, `
		SELECT id, hardware_hash, simhash, persistent_id, gpu_renderer, platform, first_seen_at, last_seen_at, total_visits, trials_claimed
		FROM visitors WHERE persistent_id = $1 LIMIT 1`, persistentID)
	return scanPGVisitor(row)
}

func (p *PostgresStore) FindVisitorsByHardwareHash(ctx context.Context, hwHash string) ([]domain.Visitor, error) {
	rows, err := p.readPool.Query(ctx, `
		SELECT id, hardware_hash, simhash, persistent_id, gpu_renderer, platform, first_seen_at, last_seen_at, total_visits, trials_claimed
		FROM visitors WHERE hardware_hash = $1`, hwHash)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanPGVisitors(rows)
}

func (p *PostgresStore) ListRecentVisitors(ctx context.Context, limit int) ([]domain.Visitor, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := p.readPool.Query(ctx, `
		SELECT id, hardware_hash, simhash, persistent_id, gpu_renderer, platform, first_seen_at, last_seen_at, total_visits, trials_claimed
		FROM visitors ORDER BY last_seen_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanPGVisitors(rows)
}

func (p *PostgresStore) IncrementVisitorTrials(ctx context.Context, visitorID string) error {
	tx, err := p.writePool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `UPDATE visitors SET trials_claimed = trials_claimed + 1 WHERE id = $1`, visitorID); err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]string{"visitor_id": visitorID})
	if _, err := tx.Exec(ctx, `
		INSERT INTO outbox_events (aggregate_type, aggregate_id, event_type, payload)
		VALUES ('visitor', $1, 'trial.claimed', $2::jsonb)`, visitorID, string(payload)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *PostgresStore) SaveRiskEvent(ctx context.Context, ev domain.RiskEvent) error {
	sigBytes, err := json.Marshal(ev.Signals)
	if err != nil {
		return err
	}
	evBytes, _ := json.Marshal(ev)

	tx, err := p.writePool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `
		INSERT INTO risk_events (request_id, visitor_id, match_type, confidence, ip, subnet_24, tls_ja4, canonical_email, action, risk_score, verdict, signals_json, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13)`,
		ev.RequestID, ev.VisitorID, ev.MatchType, ev.Confidence, ev.IP, ev.Subnet24, ev.TLSJA4,
		ev.CanonicalEmail, ev.Action, ev.RiskScore, string(ev.Verdict), string(sigBytes), ev.CreatedAt,
	); err != nil {
		return err
	}

	// Transactional Outbox write in the same ACID transaction.
	if _, err := tx.Exec(ctx, `
		INSERT INTO outbox_events (aggregate_type, aggregate_id, event_type, payload)
		VALUES ('risk_event', $1, 'events.collected', $2::jsonb)`,
		ev.RequestID, string(evBytes)); err != nil {
		return err
	}

	return tx.Commit(ctx)
}

func (p *PostgresStore) GetRiskEventByRequestID(ctx context.Context, requestID string) (*domain.RiskEvent, error) {
	row := p.readPool.QueryRow(ctx, `
		SELECT request_id, visitor_id, match_type, confidence, ip, subnet_24, tls_ja4, canonical_email, action, risk_score, verdict, signals_json, created_at
		FROM risk_events WHERE request_id = $1`, requestID)

	var ev domain.RiskEvent
	var sigJSON []byte
	var verdictStr string
	err := row.Scan(&ev.RequestID, &ev.VisitorID, &ev.MatchType, &ev.Confidence, &ev.IP, &ev.Subnet24,
		&ev.TLSJA4, &ev.CanonicalEmail, &ev.Action, &ev.RiskScore, &verdictStr, &sigJSON, &ev.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ev.Verdict = domain.Verdict(verdictStr)
	_ = json.Unmarshal(sigJSON, &ev.Signals)
	return &ev, nil
}

func (p *PostgresStore) UpdateRiskEventVerification(ctx context.Context, requestID, canonicalEmail, action string, score int, verdict domain.Verdict) error {
	_, err := p.writePool.Exec(ctx, `
		UPDATE risk_events SET canonical_email = $1, action = $2, risk_score = $3, verdict = $4 WHERE request_id = $5`,
		canonicalEmail, action, score, string(verdict), requestID)
	return err
}

func (p *PostgresStore) LinkExternalUser(ctx context.Context, visitorID, externalUserID, canonicalEmail string) error {
	_, err := p.writePool.Exec(ctx, `
		INSERT INTO identity_links (visitor_id, external_user_id, canonical_email)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		visitorID, externalUserID, canonicalEmail)
	return err
}

func (p *PostgresStore) GetLinkedExternalUsers(ctx context.Context, visitorID string) ([]string, error) {
	rows, err := p.readPool.Query(ctx, `SELECT external_user_id FROM identity_links WHERE visitor_id = $1`, visitorID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (p *PostgresStore) CountLinkedUsersByCanonicalEmail(ctx context.Context, canonicalEmail string) (int, error) {
	if canonicalEmail == "" {
		return 0, nil
	}
	var count int
	err := p.readPool.QueryRow(ctx, `SELECT COUNT(DISTINCT external_user_id) FROM identity_links WHERE canonical_email = $1`, canonicalEmail).Scan(&count)
	return count, err
}

func (p *PostgresStore) CountRecentEventsByVisitor(ctx context.Context, visitorID string, since time.Time) (int, error) {
	var count int
	err := p.readPool.QueryRow(ctx, `SELECT COUNT(*) FROM risk_events WHERE visitor_id = $1 AND created_at >= $2`, visitorID, since).Scan(&count)
	return count, err
}

func (p *PostgresStore) CountRecentEventsBySubnet(ctx context.Context, subnet24 string, since time.Time) (int, error) {
	var count int
	err := p.readPool.QueryRow(ctx, `SELECT COUNT(*) FROM risk_events WHERE subnet_24 = $1 AND created_at >= $2`, subnet24, since).Scan(&count)
	return count, err
}

func (p *PostgresStore) Close() error {
	p.writePool.Close()
	if p.readPool != p.writePool {
		p.readPool.Close()
	}
	return nil
}

func scanPGVisitor(row pgx.Row) (*domain.Visitor, error) {
	var v domain.Visitor
	var sim int64
	err := row.Scan(&v.ID, &v.HardwareHash, &sim, &v.PersistentID, &v.GPURenderer, &v.Platform,
		&v.FirstSeenAt, &v.LastSeenAt, &v.TotalVisits, &v.TrialsClaimed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v.SimHash = uint64(sim)
	return &v, nil
}

func scanPGVisitors(rows pgx.Rows) ([]domain.Visitor, error) {
	var list []domain.Visitor
	for rows.Next() {
		v, err := scanPGVisitor(rows)
		if err != nil {
			return nil, err
		}
		if v != nil {
			list = append(list, *v)
		}
	}
	return list, rows.Err()
}
