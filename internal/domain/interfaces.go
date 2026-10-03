package domain

import (
	"context"
	"time"
)

// Store abstracts persistence (SQLite in Dev Mode, PostgreSQL in Prod Mode).
type Store interface {
	UpsertVisitor(ctx context.Context, v Visitor) (Visitor, error)
	GetVisitorByID(ctx context.Context, visitorID string) (*Visitor, error)
	FindVisitorByPersistentID(ctx context.Context, persistentID string) (*Visitor, error)
	FindVisitorsByHardwareHash(ctx context.Context, hwHash string) ([]Visitor, error)
	ListRecentVisitors(ctx context.Context, limit int) ([]Visitor, error)
	IncrementVisitorTrials(ctx context.Context, visitorID string) error

	SaveRiskEvent(ctx context.Context, ev RiskEvent) error
	GetRiskEventByRequestID(ctx context.Context, requestID string) (*RiskEvent, error)
	UpdateRiskEventVerification(ctx context.Context, requestID, canonicalEmail, action string, score int, verdict Verdict) error

	LinkExternalUser(ctx context.Context, visitorID, externalUserID, canonicalEmail string) error
	GetLinkedExternalUsers(ctx context.Context, visitorID string) ([]string, error)
	CountLinkedUsersByCanonicalEmail(ctx context.Context, canonicalEmail string) (int, error)

	CountRecentEventsByVisitor(ctx context.Context, visitorID string, since time.Time) (int, error)
	CountRecentEventsBySubnet(ctx context.Context, subnet24 string, since time.Time) (int, error)

	Close() error
}

// Cache abstracts fast-path state (In-Memory LRU/TTL in Dev Mode, Redis in Prod Mode).
type Cache interface {
	Get(ctx context.Context, key string) (string, bool, error)
	Set(ctx context.Context, key string, val string, ttl time.Duration) error
	Del(ctx context.Context, key string) error
	IncrWithTTL(ctx context.Context, key string, ttl time.Duration) (int64, error)
	SetNX(ctx context.Context, key string, val string, ttl time.Duration) (bool, error)
	ModeName() string
	Close() error
}

// EventBus abstracts async event publishing (In-Memory channel in Dev, Redpanda/Kafka in Prod).
type EventBus interface {
	Publish(ctx context.Context, topic string, key string, payload []byte) error
	Close() error
}
