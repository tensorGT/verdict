package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/tensorGT/verdict/internal/domain"
	_ "modernc.org/sqlite"
)

// SQLiteStore implements domain.Store using pure-Go SQLite for Dev Mode.
type SQLiteStore struct {
	db *sql.DB
}

// NewSQLiteStore opens (or creates) a SQLite database and initializes the schema.
func NewSQLiteStore(path string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("configure sqlite pragmas: %w", err)
	}

	s := &SQLiteStore{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *SQLiteStore) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS visitors (
	id TEXT PRIMARY KEY,
	hardware_hash TEXT NOT NULL,
	simhash INTEGER NOT NULL,
	persistent_id TEXT,
	gpu_renderer TEXT,
	platform TEXT NOT NULL,
	first_seen_at TEXT NOT NULL,
	last_seen_at TEXT NOT NULL,
	total_visits INTEGER NOT NULL DEFAULT 1,
	trials_claimed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_visitors_hw ON visitors(hardware_hash);
CREATE INDEX IF NOT EXISTS idx_visitors_pid ON visitors(persistent_id);

CREATE TABLE IF NOT EXISTS risk_events (
	request_id TEXT PRIMARY KEY,
	visitor_id TEXT NOT NULL,
	match_type TEXT NOT NULL,
	confidence REAL NOT NULL,
	ip TEXT NOT NULL,
	subnet_24 TEXT NOT NULL,
	tls_ja4 TEXT,
	canonical_email TEXT,
	action TEXT,
	risk_score INTEGER NOT NULL DEFAULT 0,
	verdict TEXT NOT NULL DEFAULT 'allow',
	signals_json TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_visitor_time ON risk_events(visitor_id, created_at);
CREATE INDEX IF NOT EXISTS idx_events_subnet_time ON risk_events(subnet_24, created_at);

CREATE TABLE IF NOT EXISTS identity_links (
	visitor_id TEXT NOT NULL,
	external_user_id TEXT NOT NULL,
	canonical_email TEXT,
	created_at TEXT NOT NULL,
	PRIMARY KEY (visitor_id, external_user_id)
);
CREATE INDEX IF NOT EXISTS idx_links_email ON identity_links(canonical_email);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate sqlite schema: %w", err)
	}
	return nil
}

func (s *SQLiteStore) UpsertVisitor(ctx context.Context, v domain.Visitor) (domain.Visitor, error) {
	now := time.Now().UTC()
	existing, err := s.GetVisitorByID(ctx, v.ID)
	if err != nil {
		return domain.Visitor{}, err
	}
	if existing == nil {
		if v.FirstSeenAt.IsZero() {
			v.FirstSeenAt = now
		}
		v.LastSeenAt = now
		if v.TotalVisits == 0 {
			v.TotalVisits = 1
		}
		_, err := s.db.ExecContext(ctx, `
			INSERT INTO visitors (id, hardware_hash, simhash, persistent_id, gpu_renderer, platform, first_seen_at, last_seen_at, total_visits, trials_claimed)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			v.ID, v.HardwareHash, int64(v.SimHash), v.PersistentID, v.GPURenderer, v.Platform,
			v.FirstSeenAt.Format(time.RFC3339Nano), v.LastSeenAt.Format(time.RFC3339Nano), v.TotalVisits, v.TrialsClaimed,
		)
		return v, err
	}

	existing.LastSeenAt = now
	existing.TotalVisits++
	if v.PersistentID != "" {
		existing.PersistentID = v.PersistentID
	}
	_, err = s.db.ExecContext(ctx, `
		UPDATE visitors SET last_seen_at = ?, total_visits = ?, persistent_id = ? WHERE id = ?`,
		existing.LastSeenAt.Format(time.RFC3339Nano), existing.TotalVisits, existing.PersistentID, existing.ID,
	)
	return *existing, err
}

func (s *SQLiteStore) GetVisitorByID(ctx context.Context, visitorID string) (*domain.Visitor, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, hardware_hash, simhash, persistent_id, gpu_renderer, platform, first_seen_at, last_seen_at, total_visits, trials_claimed
		FROM visitors WHERE id = ?`, visitorID)
	return scanVisitor(row)
}

func (s *SQLiteStore) FindVisitorByPersistentID(ctx context.Context, persistentID string) (*domain.Visitor, error) {
	if persistentID == "" {
		return nil, nil
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, hardware_hash, simhash, persistent_id, gpu_renderer, platform, first_seen_at, last_seen_at, total_visits, trials_claimed
		FROM visitors WHERE persistent_id = ? LIMIT 1`, persistentID)
	return scanVisitor(row)
}

func (s *SQLiteStore) FindVisitorsByHardwareHash(ctx context.Context, hwHash string) ([]domain.Visitor, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, hardware_hash, simhash, persistent_id, gpu_renderer, platform, first_seen_at, last_seen_at, total_visits, trials_claimed
		FROM visitors WHERE hardware_hash = ?`, hwHash)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanVisitors(rows)
}

func (s *SQLiteStore) ListRecentVisitors(ctx context.Context, limit int) ([]domain.Visitor, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, hardware_hash, simhash, persistent_id, gpu_renderer, platform, first_seen_at, last_seen_at, total_visits, trials_claimed
		FROM visitors ORDER BY last_seen_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanVisitors(rows)
}

func (s *SQLiteStore) IncrementVisitorTrials(ctx context.Context, visitorID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE visitors SET trials_claimed = trials_claimed + 1 WHERE id = ?`, visitorID)
	return err
}

func (s *SQLiteStore) SaveRiskEvent(ctx context.Context, ev domain.RiskEvent) error {
	sigBytes, err := json.Marshal(ev.Signals)
	if err != nil {
		return err
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO risk_events (request_id, visitor_id, match_type, confidence, ip, subnet_24, tls_ja4, canonical_email, action, risk_score, verdict, signals_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.RequestID, ev.VisitorID, ev.MatchType, ev.Confidence, ev.IP, ev.Subnet24, ev.TLSJA4,
		ev.CanonicalEmail, ev.Action, ev.RiskScore, string(ev.Verdict), string(sigBytes), ev.CreatedAt.Format(time.RFC3339Nano),
	)
	return err
}

func (s *SQLiteStore) GetRiskEventByRequestID(ctx context.Context, requestID string) (*domain.RiskEvent, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT request_id, visitor_id, match_type, confidence, ip, subnet_24, tls_ja4, canonical_email, action, risk_score, verdict, signals_json, created_at
		FROM risk_events WHERE request_id = ?`, requestID)

	var ev domain.RiskEvent
	var sigJSON, createdStr, verdictStr string
	var tlsJA4, email, action sql.NullString
	err := row.Scan(&ev.RequestID, &ev.VisitorID, &ev.MatchType, &ev.Confidence, &ev.IP, &ev.Subnet24,
		&tlsJA4, &email, &action, &ev.RiskScore, &verdictStr, &sigJSON, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ev.TLSJA4 = tlsJA4.String
	ev.CanonicalEmail = email.String
	ev.Action = action.String
	ev.Verdict = domain.Verdict(verdictStr)
	_ = json.Unmarshal([]byte(sigJSON), &ev.Signals)
	ev.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	return &ev, nil
}

func (s *SQLiteStore) UpdateRiskEventVerification(ctx context.Context, requestID, canonicalEmail, action string, score int, verdict domain.Verdict) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE risk_events SET canonical_email = ?, action = ?, risk_score = ?, verdict = ? WHERE request_id = ?`,
		canonicalEmail, action, score, string(verdict), requestID)
	return err
}

func (s *SQLiteStore) LinkExternalUser(ctx context.Context, visitorID, externalUserID, canonicalEmail string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO identity_links (visitor_id, external_user_id, canonical_email, created_at)
		VALUES (?, ?, ?, ?)`,
		visitorID, externalUserID, canonicalEmail, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func (s *SQLiteStore) GetLinkedExternalUsers(ctx context.Context, visitorID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT external_user_id FROM identity_links WHERE visitor_id = ?`, visitorID)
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

func (s *SQLiteStore) CountLinkedUsersByCanonicalEmail(ctx context.Context, canonicalEmail string) (int, error) {
	if canonicalEmail == "" {
		return 0, nil
	}
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT external_user_id) FROM identity_links WHERE canonical_email = ?`, canonicalEmail).Scan(&count)
	return count, err
}

func (s *SQLiteStore) CountRecentEventsByVisitor(ctx context.Context, visitorID string, since time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM risk_events WHERE visitor_id = ? AND created_at >= ?`,
		visitorID, since.UTC().Format(time.RFC3339Nano)).Scan(&count)
	return count, err
}

func (s *SQLiteStore) CountRecentEventsBySubnet(ctx context.Context, subnet24 string, since time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM risk_events WHERE subnet_24 = ? AND created_at >= ?`,
		subnet24, since.UTC().Format(time.RFC3339Nano)).Scan(&count)
	return count, err
}

func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanVisitor(row rowScanner) (*domain.Visitor, error) {
	var v domain.Visitor
	var sim int64
	var pid, gpu sql.NullString
	var firstStr, lastStr string
	err := row.Scan(&v.ID, &v.HardwareHash, &sim, &pid, &gpu, &v.Platform, &firstStr, &lastStr, &v.TotalVisits, &v.TrialsClaimed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v.SimHash = uint64(sim)
	v.PersistentID = pid.String
	v.GPURenderer = gpu.String
	v.FirstSeenAt, _ = time.Parse(time.RFC3339Nano, firstStr)
	v.LastSeenAt, _ = time.Parse(time.RFC3339Nano, lastStr)
	return &v, nil
}

func scanVisitors(rows *sql.Rows) ([]domain.Visitor, error) {
	var list []domain.Visitor
	for rows.Next() {
		v, err := scanVisitor(rows)
		if err != nil {
			return nil, err
		}
		if v != nil {
			list = append(list, *v)
		}
	}
	return list, rows.Err()
}
