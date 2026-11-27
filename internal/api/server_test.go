package api_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tensorGT/verdict/internal/activity"
	"github.com/tensorGT/verdict/internal/api"
	"github.com/tensorGT/verdict/internal/cache"
	"github.com/tensorGT/verdict/internal/config"
	"github.com/tensorGT/verdict/internal/domain"
	"github.com/tensorGT/verdict/internal/events"
	"github.com/tensorGT/verdict/internal/observability"
	"github.com/tensorGT/verdict/internal/risk"
	"github.com/tensorGT/verdict/internal/storage"
)

func TestAppSignupAdminPolicyAndActivityLog(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.NewSQLiteStore(filepath.Join(dir, "app.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	memCache := cache.NewMemoryCache(1000)
	defer memCache.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bus := events.NewMemoryBus(logger)
	cfg := config.Load()
	metrics := &observability.Metrics{}
	logPath := filepath.Join(dir, "tmp-activity.jsonl")
	actLog := activity.NewLogger(logPath)
	engine := risk.NewEngine(store, memCache, bus, cfg)
	srv := api.NewServer(engine, memCache, cfg, nil, metrics, actLog)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Challenge -> Collect
	chRes, err := http.Get(ts.URL + "/v1/challenge")
	if err != nil {
		t.Fatalf("challenge: %v", err)
	}
	var ch domain.ChallengeResponse
	_ = json.NewDecoder(chRes.Body).Decode(&ch)
	chRes.Body.Close()

	colBody, _ := json.Marshal(domain.CollectRequest{
		Nonce:   ch.Nonce,
		Signals: domain.SignalPayload{Platform: "web", WebGLRenderer: "RTX 3070"},
	})
	colRes, err := http.Post(ts.URL+"/v1/collect", "application/json", bytes.NewReader(colBody))
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	var col domain.CollectResponse
	_ = json.NewDecoder(colRes.Body).Decode(&col)
	colRes.Body.Close()

	// 2. App Signup + Free Trial
	suBody, _ := json.Marshal(map[string]any{
		"request_id": col.RequestID,
		"email":      "tester@gmail.com",
		"password":   "pw123",
		"want_trial": true,
	})
	suRes, err := http.Post(ts.URL+"/v1/app/signup", "application/json", bytes.NewReader(suBody))
	if err != nil {
		t.Fatalf("signup: %v", err)
	}
	var su map[string]any
	_ = json.NewDecoder(suRes.Body).Decode(&su)
	suRes.Body.Close()
	if su["account_created"] != true || su["trial_granted"] != true {
		t.Fatalf("expected account_created=true and trial_granted=true, got %+v", su)
	}

	// 3. Admin Policy Update
	polUpdate, _ := json.Marshal(map[string]any{
		"challenge_threshold":  20,
		"deny_trial_threshold": 40,
		"block_threshold":      70,
	})
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/v1/admin/policy", bytes.NewReader(polUpdate))
	req.Header.Set("Content-Type", "application/json")
	polRes, err := http.DefaultClient.Do(req)
	if err != nil || polRes.StatusCode != http.StatusOK {
		t.Fatalf("policy update failed: %v", err)
	}
	polRes.Body.Close()

	// 4. Verify temporary JSONL activity log and Prometheus /metrics
	rawLog, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(rawLog), "app.signup") {
		t.Fatalf("expected app.signup in tmp-activity.jsonl, got err=%v content=%q", err, string(rawLog))
	}

	metRes, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("metrics: %v", err)
	}
	metBytes, _ := io.ReadAll(metRes.Body)
	metRes.Body.Close()
	if !strings.Contains(string(metBytes), "verdict_collect_total 1") {
		t.Fatalf("expected verdict_collect_total 1 in /metrics, got %s", string(metBytes))
	}
}
