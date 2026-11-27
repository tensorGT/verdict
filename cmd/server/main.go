package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tensorGT/verdict/internal/activity"
	"github.com/tensorGT/verdict/internal/api"
	"github.com/tensorGT/verdict/internal/cache"
	"github.com/tensorGT/verdict/internal/config"
	"github.com/tensorGT/verdict/internal/domain"
	"github.com/tensorGT/verdict/internal/events"
	"github.com/tensorGT/verdict/internal/observability"
	"github.com/tensorGT/verdict/internal/risk"
	"github.com/tensorGT/verdict/internal/storage"
	"google.golang.org/grpc"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg := config.Load()

	if cfg.Mode == config.ModeProd && cfg.IsDevFallback() && !cfg.AllowDevInProd {
		logger.Error("refusing to start in prod mode without DATABASE_URL and REDIS_ADDR (set ALLOW_DEV_IN_PROD=true to override)")
		os.Exit(1)
	}

	cfg.LogStartupBanner(logger)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var store domain.Store
	var cch domain.Cache
	var err error

	if cfg.IsDevFallback() {
		store, err = storage.NewSQLiteStore(cfg.SQLitePath)
		if err != nil {
			logger.Error("failed to initialize sqlite store", "err", err)
			os.Exit(1)
		}
		cch = cache.NewMemoryCache(10000)
	} else {
		store, err = storage.NewPostgresStore(ctx, cfg.DatabaseURL, cfg.DatabaseReadURL)
		if err != nil {
			logger.Error("failed to initialize postgres store", "err", err)
			os.Exit(1)
		}
		cch, err = cache.NewRedisCache(ctx, cfg.RedisAddr)
		if err != nil {
			logger.Error("failed to initialize redis cache", "err", err)
			os.Exit(1)
		}
		logger.Info("production data layer connected", "cache", cch.ModeName())
	}
	defer store.Close()
	defer cch.Close()

	var bus domain.EventBus
	if cfg.KafkaBrokers != "" {
		bus, err = events.NewKafkaBus(ctx, cfg.KafkaBrokers)
		if err != nil {
			logger.Warn("failed to connect kafka, falling back to memory bus", "err", err)
			bus = events.NewMemoryBus(logger)
		}
	} else {
		bus = events.NewMemoryBus(logger)
	}
	defer bus.Close()

	metrics := &observability.Metrics{}
	actLog := activity.NewLogger(os.Getenv("ACTIVITY_LOG_PATH"))
	engine := risk.NewEngine(store, cch, bus, cfg)
	srv := api.NewServer(engine, cch, cfg, os.DirFS("web"), metrics, actLog)

	httpSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	grpcSrv := grpc.NewServer()
	api.RegisterGRPC(grpcSrv, engine)
	grpcLis, err := net.Listen("tcp", cfg.GRPCAddr)
	if err != nil {
		logger.Error("failed to listen on gRPC addr", "addr", cfg.GRPCAddr, "err", err)
		os.Exit(1)
	}

	go func() {
		logger.Info("gRPC risk server listening", "addr", cfg.GRPCAddr)
		if err := grpcSrv.Serve(grpcLis); err != nil {
			logger.Error("gRPC server error", "err", err)
		}
	}()

	go func() {
		logger.Info("HTTP server listening", "addr", cfg.HTTPAddr, "demo", "http://localhost"+cfg.HTTPAddr+"/demo/")
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server error", "err", err)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	grpcSrv.GracefulStop()
	_ = httpSrv.Shutdown(shutCtx)
	logger.Info("verdict server stopped")
}
