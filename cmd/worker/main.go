package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tensorGT/verdict/internal/cache"
	"github.com/tensorGT/verdict/internal/config"
	"github.com/tensorGT/verdict/internal/domain"
	"github.com/tensorGT/verdict/internal/events"
	"github.com/tensorGT/verdict/internal/storage"
	"github.com/tensorGT/verdict/internal/worker"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg := config.Load()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	shards := strings.Split(cfg.WorkerShards, ",")
	ring := worker.NewHashRing(shards, 150)

	var cch domain.Cache
	if cfg.RedisAddr != "" {
		rc, err := cache.NewRedisCache(ctx, cfg.RedisAddr)
		if err != nil {
			logger.Error("worker failed to connect redis", "err", err)
			os.Exit(1)
		}
		cch = rc
	} else {
		cch = cache.NewMemoryCache(10000)
	}
	defer cch.Close()

	var bus domain.EventBus
	if cfg.KafkaBrokers != "" {
		kb, err := events.NewKafkaBus(ctx, cfg.KafkaBrokers)
		if err != nil {
			logger.Error("worker failed to connect kafka", "err", err)
			os.Exit(1)
		}
		bus = kb
	} else {
		bus = events.NewMemoryBus(logger)
	}
	defer bus.Close()

	var archiver *storage.S3Archiver
	if cfg.S3Endpoint != "" {
		ar, err := storage.NewS3Archiver(ctx, cfg.S3Endpoint, cfg.S3AccessKey, cfg.S3SecretKey, cfg.S3Bucket)
		if err != nil {
			logger.Warn("s3 archiver disabled", "err", err)
		} else {
			archiver = ar
		}
	}

	dispatcher := worker.NewWebhookDispatcher(bus, cfg.WebhookSecret)
	logger.Info("verdict sharded worker started", "instance", cfg.InstanceID, "shards", shards)

	if cfg.KafkaBrokers == "" {
		<-ctx.Done()
		logger.Info("worker stopped (no kafka configured)")
		return
	}

	err := events.ConsumeTopic(ctx, cfg.KafkaBrokers, "verdict-workers", "events.collected", func(key, value []byte) error {
		var ev domain.RiskEvent
		if err := json.Unmarshal(value, &ev); err != nil {
			return nil
		}
		// Consistent-hash shard ownership + Redis distributed lock.
		if owner := ring.GetOwner(ev.VisitorID); owner != cfg.InstanceID {
			return nil
		}
		locked, _ := cch.SetNX(ctx, "lock:worker:ev:"+ev.RequestID, cfg.InstanceID, 30*time.Second)
		if !locked {
			return nil
		}

		if archiver != nil {
			if objKey, err := archiver.ArchiveTelemetry(ctx, value); err == nil {
				logger.Debug("archived telemetry to S3", "key", objKey)
			}
		}

		// Simple fraud-ring/velocity alert trigger.
		subCount, _ := cch.IncrWithTTL(ctx, "graph:sub24:"+ev.Subnet24, 24*time.Hour)
		if subCount >= 5 {
			alert := map[string]any{
				"event":      "fraud_ring.subnet_spike",
				"subnet_24":  ev.Subnet24,
				"visitor_id": ev.VisitorID,
				"count_24h":  subCount,
			}
			alertBytes, _ := json.Marshal(alert)
			_ = bus.Publish(ctx, "abuse.detected", ev.Subnet24, alertBytes)
			if cfg.WebhookURL != "" {
				_ = dispatcher.Dispatch(ctx, cfg.WebhookURL, alert)
			}
		}
		return nil
	})
	if err != nil && ctx.Err() == nil {
		logger.Error("worker consumer exited", "err", err)
	}
}
