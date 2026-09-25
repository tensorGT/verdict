package config

import (
	"log/slog"
	"os"
	"strings"
)

// Mode represents the runtime environment mode of the server.
type Mode string

const (
	ModeDev  Mode = "dev"
	ModeProd Mode = "prod"
)

// Config holds all service configuration loaded from environment variables.
type Config struct {
	Mode            Mode
	HTTPAddr        string
	GRPCAddr        string
	SQLitePath      string
	DatabaseURL     string
	DatabaseReadURL string
	RedisAddr       string
	KafkaBrokers    string
	S3Endpoint      string
	S3AccessKey     string
	S3SecretKey     string
	S3Bucket        string
	InstanceID      string
	WorkerShards    string
	WebhookURL      string
	WebhookSecret   string
	HMACSecret      string
	SealSecret      string
	PolicyPath      string
	PublicAPIKey    string
	SecretAPIKey    string
	AllowDevInProd  bool
}

// Load reads configuration from environment variables with sensible Dev Mode defaults.
func Load() Config {
	modeStr := strings.ToLower(strings.TrimSpace(getEnv("APP_ENV", "dev")))
	mode := ModeDev
	if modeStr == "prod" || modeStr == "production" {
		mode = ModeProd
	}

	hmacSecret := getEnv("HMAC_SECRET", "dev-insecure-hmac-secret-change-me")
	dbURL := os.Getenv("DATABASE_URL")
	readURL := os.Getenv("DATABASE_READ_URL")
	if readURL == "" {
		readURL = dbURL
	}
	return Config{
		Mode:            mode,
		HTTPAddr:        getEnv("HTTP_ADDR", ":8080"),
		GRPCAddr:        getEnv("GRPC_ADDR", ":50051"),
		SQLitePath:      getEnv("SQLITE_PATH", "./verdict-dev.db"),
		DatabaseURL:     dbURL,
		DatabaseReadURL: readURL,
		RedisAddr:       os.Getenv("REDIS_ADDR"),
		KafkaBrokers:    os.Getenv("KAFKA_BROKERS"),
		S3Endpoint:      os.Getenv("S3_ENDPOINT"),
		S3AccessKey:     getEnv("S3_ACCESS_KEY", "verdictadmin"),
		S3SecretKey:     getEnv("S3_SECRET_KEY", "verdictadmin_secret"),
		S3Bucket:        getEnv("S3_BUCKET", "verdict-telemetry"),
		InstanceID:      getEnv("INSTANCE_ID", "api-1"),
		WorkerShards:    getEnv("WORKER_SHARDS", "worker-1,worker-2"),
		WebhookURL:      os.Getenv("WEBHOOK_URL"),
		WebhookSecret:   getEnv("WEBHOOK_SECRET", hmacSecret),
		HMACSecret:      hmacSecret,
		SealSecret:      getEnv("SEAL_SECRET", hmacSecret),
		PolicyPath:      os.Getenv("POLICY_PATH"),
		PublicAPIKey:    getEnv("PUBLIC_API_KEY", "pk_dev_public"),
		SecretAPIKey:    getEnv("SECRET_API_KEY", "sk_dev_secret"),
		AllowDevInProd:  getEnv("ALLOW_DEV_IN_PROD", "false") == "true",
	}
}

// IsDevFallback returns true when the service is running on in-memory cache and SQLite.
func (c Config) IsDevFallback() bool {
	return c.Mode == ModeDev || c.DatabaseURL == "" || c.RedisAddr == ""
}

// LogStartupBanner emits a loud warning when running in Dev Mode with in-memory cache/SQLite.
func (c Config) LogStartupBanner(logger *slog.Logger) {
	if c.IsDevFallback() {
		logger.Warn("================================================================================")
		logger.Warn("DEV MODE ACTIVE: Using in-memory cache & SQLite (NOT MEANT FOR PRODUCTION!)")
		logger.Warn("State is NOT shared across instances; cache & rate-limit counters reset on exit.")
		logger.Warn("Configure DATABASE_URL, REDIS_ADDR, and APP_ENV=prod for production mode.")
		logger.Warn("================================================================================")
	}
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
