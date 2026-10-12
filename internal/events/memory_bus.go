package events

import (
	"context"
	"log/slog"
)

// MemoryBus is a non-persistent in-memory EventBus for Dev Mode.
type MemoryBus struct {
	logger *slog.Logger
}

// NewMemoryBus creates an in-memory event bus that logs published events in Dev Mode.
func NewMemoryBus(logger *slog.Logger) *MemoryBus {
	return &MemoryBus{logger: logger}
}

func (b *MemoryBus) Publish(_ context.Context, topic string, key string, payload []byte) error {
	b.logger.Debug("dev-event-bus published", "topic", topic, "key", key, "bytes", len(payload))
	return nil
}

func (b *MemoryBus) Close() error {
	return nil
}
