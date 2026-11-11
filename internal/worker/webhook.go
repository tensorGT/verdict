package worker

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/tensorGT/verdict/internal/domain"
)

// SignWebhook computes an HMAC-SHA256 signature for webhook payload verification.
func SignWebhook(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// WebhookDispatcher delivers HMAC-signed abuse alerts with exponential backoff + jitter and DLQ fallback.
type WebhookDispatcher struct {
	client *http.Client
	bus    domain.EventBus
	secret string
}

func NewWebhookDispatcher(bus domain.EventBus, secret string) *WebhookDispatcher {
	return &WebhookDispatcher{
		client: &http.Client{Timeout: 5 * time.Second},
		bus:    bus,
		secret: secret,
	}
}

func (d *WebhookDispatcher) Dispatch(ctx context.Context, targetURL string, event any) error {
	if targetURL == "" {
		return nil
	}
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	sig := SignWebhook(d.secret, body)

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(100*(1<<attempt)) * time.Millisecond
			jitter := time.Duration(rand.Int64N(50)) * time.Millisecond
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff + jitter):
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Verdict-Signature", sig)

		resp, err := d.client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil
			}
			lastErr = fmt.Errorf("webhook status %d", resp.StatusCode)
		} else {
			lastErr = err
		}
	}

	// Dead Letter Queue fallback on exhaustion.
	if d.bus != nil {
		dlqMsg, _ := json.Marshal(map[string]any{
			"target_url": targetURL,
			"error":      fmt.Sprint(lastErr),
			"payload":    json.RawMessage(body),
			"failed_at":  time.Now().UTC().Format(time.RFC3339),
		})
		_ = d.bus.Publish(ctx, "webhooks.dlq", targetURL, dlqMsg)
	}
	return lastErr
}
