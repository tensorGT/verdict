package cache

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/redis/go-redis/v9"
	"golang.org/x/sync/singleflight"
)

// RedisCache implements domain.Cache with singleflight and TTL jitter to prevent cache stampedes.
type RedisCache struct {
	client *redis.Client
	sf     singleflight.Group
}

// NewRedisCache connects to Redis and verifies connectivity.
func NewRedisCache(ctx context.Context, addr string) (*RedisCache, error) {
	c := redis.NewClient(&redis.Options{
		Addr:         addr,
		DialTimeout:  3 * time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
	if err := c.Ping(ctx).Err(); err != nil {
		_ = c.Close()
		return nil, err
	}
	return &RedisCache{client: c}, nil
}

func (r *RedisCache) ModeName() string {
	return "prod-redis"
}

func (r *RedisCache) Get(ctx context.Context, key string) (string, bool, error) {
	v, err := r.client.Get(ctx, key).Result()
	if err == redis.Nil {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// GetOrLoad implements Cache-Aside with Singleflight + TTL Jitter.
func (r *RedisCache) GetOrLoad(ctx context.Context, key string, ttl time.Duration, loader func() (string, error)) (string, error) {
	if v, ok, err := r.Get(ctx, key); err == nil && ok {
		return v, nil
	}
	res, err, _ := r.sf.Do(key, func() (any, error) {
		val, err := loader()
		if err != nil {
			return "", err
		}
		_ = r.Set(ctx, key, val, withJitter(ttl))
		return val, nil
	})
	if err != nil {
		return "", err
	}
	return res.(string), nil
}

func (r *RedisCache) Set(ctx context.Context, key string, val string, ttl time.Duration) error {
	return r.client.Set(ctx, key, val, withJitter(ttl)).Err()
}

func (r *RedisCache) Del(ctx context.Context, key string) error {
	return r.client.Del(ctx, key).Err()
}

func (r *RedisCache) IncrWithTTL(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	pipe := r.client.TxPipeline()
	incr := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, ttl)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, err
	}
	return incr.Val(), nil
}

func (r *RedisCache) SetNX(ctx context.Context, key string, val string, ttl time.Duration) (bool, error) {
	return r.client.SetNX(ctx, key, val, ttl).Result()
}

func (r *RedisCache) Close() error {
	return r.client.Close()
}

func withJitter(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return ttl
	}
	jitter := time.Duration(rand.Int64N(int64(ttl/10) + 1))
	return ttl + jitter
}
