package risk_test

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tensorGT/verdict/internal/cache"
	"github.com/tensorGT/verdict/internal/config"
	"github.com/tensorGT/verdict/internal/domain"
	"github.com/tensorGT/verdict/internal/events"
	"github.com/tensorGT/verdict/internal/risk"
	"github.com/tensorGT/verdict/internal/storage"
)

func newTestEngine(t *testing.T) (*risk.Engine, *cache.MemoryCache) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := storage.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	memCache := cache.NewMemoryCache(1000)
	t.Cleanup(func() { _ = memCache.Close() })

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bus := events.NewMemoryBus(logger)
	cfg := config.Load()
	return risk.NewEngine(store, memCache, bus, cfg), memCache
}

func TestCanonicalizeEmail(t *testing.T) {
	c, alias, disp := risk.CanonicalizeEmail("J.Doe+trial99@gmail.com")
	if c != "jdoe@gmail.com" || !alias || disp {
		t.Fatalf("unexpected gmail canonicalization: got (%q, alias=%v, disp=%v)", c, alias, disp)
	}

	_, _, disp2 := risk.CanonicalizeEmail("abuser@mailinator.com")
	if !disp2 {
		t.Fatalf("expected mailinator.com to be flagged as disposable")
	}
}

func TestMemoryCacheIncrAndSetNX(t *testing.T) {
	c := cache.NewMemoryCache(10)
	ctx := context.Background()

	ok, err := c.SetNX(ctx, "lock:1", "a", time.Minute)
	if err != nil || !ok {
		t.Fatalf("expected first SetNX to succeed")
	}
	ok2, _ := c.SetNX(ctx, "lock:1", "b", time.Minute)
	if ok2 {
		t.Fatalf("expected second SetNX to fail")
	}

	n1, _ := c.IncrWithTTL(ctx, "vel:1", time.Minute)
	n2, _ := c.IncrWithTTL(ctx, "vel:1", time.Minute)
	if n1 != 1 || n2 != 2 {
		t.Fatalf("expected IncrWithTTL 1->2, got %d->%d", n1, n2)
	}
}

func TestTrialAbuseFlowAndFuzzyMatch(t *testing.T) {
	eng, _ := newTestEngine(t)
	ctx := context.Background()

	baseSignals := domain.SignalPayload{
		Platform:            "web",
		PersistentID:        "pid_abc123",
		CanvasHash:          "canvas_chrome_1",
		WebGLVendor:         "NVIDIA",
		WebGLRenderer:       "RTX 3070",
		WebGLHash:           "webgl_1",
		AudioHash:           "audio_1",
		HardwareConcurrency: 16,
		DeviceMemory:        16,
		ScreenWidth:         1920,
		ScreenHeight:        1080,
		DevicePixelRatio:    1,
		ColorDepth:          24,
		FontsHash:           "fonts_win11",
		Timezone:            "Africa/Nairobi",
	}

	// 1. First signup + trial claim -> should ALLOW
	ch1, err := eng.IssueChallenge(ctx)
	if err != nil {
		t.Fatalf("IssueChallenge: %v", err)
	}
	col1, err := eng.Collect(ctx, domain.CollectRequest{Nonce: ch1.Nonce, Signals: baseSignals}, "197.232.10.5", "")
	if err != nil {
		t.Fatalf("Collect 1: %v", err)
	}
	ver1, err := eng.Verify(ctx, col1.RequestID, domain.VerifyRequest{
		Email:          "jane.doe@gmail.com",
		ExternalUserID: "usr_1",
		Action:         "trial_claim",
	})
	if err != nil {
		t.Fatalf("Verify 1: %v", err)
	}
	if ver1.Decision.Verdict != domain.VerdictAllow {
		t.Fatalf("expected allow on first trial, got %s (score=%d)", ver1.Decision.Verdict, ver1.Decision.RiskScore)
	}

	// Replay same challenge nonce -> must fail
	if _, err := eng.Collect(ctx, domain.CollectRequest{Nonce: ch1.Nonce, Signals: baseSignals}, "197.232.10.5", ""); err == nil {
		t.Fatalf("expected replayed challenge nonce to fail")
	}

	// 2. Attacker clears cookies (no PersistentID), switches browser (new CanvasHash), uses +alias
	evadeSignals := baseSignals
	evadeSignals.PersistentID = ""
	evadeSignals.CanvasHash = "canvas_firefox_99"
	evadeSignals.IncognitoDetected = true

	ch2, _ := eng.IssueChallenge(ctx)
	col2, err := eng.Collect(ctx, domain.CollectRequest{Nonce: ch2.Nonce, Signals: evadeSignals}, "197.232.10.99", "")
	if err != nil {
		t.Fatalf("Collect 2: %v", err)
	}
	if col2.VisitorID != col1.VisitorID {
		t.Fatalf("expected fuzzy SimHash to resolve same visitor_id %s, got %s", col1.VisitorID, col2.VisitorID)
	}

	ver2, err := eng.Verify(ctx, col2.RequestID, domain.VerifyRequest{
		Email:          "janedoe+free2@gmail.com",
		ExternalUserID: "usr_2",
		Action:         "trial_claim",
	})
	if err != nil {
		t.Fatalf("Verify 2: %v", err)
	}
	if ver2.Decision.Verdict != domain.VerdictDenyTrial && ver2.Decision.Verdict != domain.VerdictBlock {
		t.Fatalf("expected deny_trial or block on repeat device+alias, got %s (score=%d)", ver2.Decision.Verdict, ver2.Decision.RiskScore)
	}
}

func TestSealAndUnsealResult(t *testing.T) {
	secret := "test-seal-secret-key"
	tok, err := risk.SealResult(secret, risk.SealedPayload{
		RequestID:  "req_123",
		VisitorID:  "vis_abc",
		Confidence: 0.95,
		MatchType:  "fuzzy_hardware_lsh",
		IssuedAt:   time.Now().UTC().Unix(),
		ExpiresAt:  time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SealResult: %v", err)
	}

	unsealed, err := risk.UnsealResult(secret, tok)
	if err != nil {
		t.Fatalf("UnsealResult: %v", err)
	}
	if unsealed.RequestID != "req_123" || unsealed.VisitorID != "vis_abc" {
		t.Fatalf("unexpected unsealed payload: %+v", unsealed)
	}

	if _, err := risk.UnsealResult("wrong-secret", tok); err == nil {
		t.Fatalf("expected unseal with wrong secret to fail")
	}
}

func TestCrossLayerConsistencyAndCustomPolicy(t *testing.T) {
	findings := risk.CheckCrossLayerConsistency(domain.SignalPayload{
		UserAgent:         "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)",
		WebGLRenderer:     "ANGLE (NVIDIA, Direct3D11)",
		OSPlatform:        "Win32",
		Timezone:          "Africa/Nairobi",
		BehavioralSampled: true,
		KeystrokeVariance: 0,
		MouseEntropy:      0,
	}, "DE")

	if len(findings) != 3 {
		t.Fatalf("expected 3 cross-layer findings, got %d: %+v", len(findings), findings)
	}

	polPath := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(polPath, []byte(`{"policy_id":"pol_strict","block_threshold":50,"weights":{"incognito_mode":55}}`), 0600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	pol, err := risk.LoadPolicy(polPath)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	if pol.PolicyID != "pol_strict" || pol.BlockThreshold != 50 {
		t.Fatalf("unexpected custom policy: %+v", pol)
	}
}

func TestCrossBrowserEdgeAndBraveDetection(t *testing.T) {
	eng, _ := newTestEngine(t)
	ctx := context.Background()

	chrome := domain.SignalPayload{
		Platform:            "web",
		CanvasHash:          "be57e382",
		WebGLRenderer:       "ANGLE (Intel, Intel(R) UHD Graphics 620)",
		AudioHash:           "f3b19dd3",
		FontsHash:           "db7fc734",
		HardwareConcurrency: 8,
		DeviceMemory:        8,
		ScreenWidth:         1920,
		ScreenHeight:        1080,
		Timezone:            "Africa/Nairobi",
	}

	ch1, _ := eng.IssueChallenge(ctx)
	col1, err := eng.Collect(ctx, domain.CollectRequest{Nonce: ch1.Nonce, Signals: chrome}, "197.232.10.5", "")
	if err != nil {
		t.Fatalf("Collect Chrome: %v", err)
	}
	_, _ = eng.Verify(ctx, col1.RequestID, domain.VerifyRequest{Email: "rac@gmail.com", ExternalUserID: "u1", Action: "trial_claim"})

	// Edge: same GPU/Canvas/Audio, slightly different FontsHash
	edge := chrome
	edge.FontsHash = "a7c72974"
	ch2, _ := eng.IssueChallenge(ctx)
	col2, err := eng.Collect(ctx, domain.CollectRequest{Nonce: ch2.Nonce, Signals: edge}, "197.232.10.5", "")
	if err != nil {
		t.Fatalf("Collect Edge: %v", err)
	}
	if col2.VisitorID != col1.VisitorID {
		t.Fatalf("expected Edge to match Chrome visitor %s, got %s", col1.VisitorID, col2.VisitorID)
	}

	// Brave: farbled Canvas/Audio/WebGLRenderer="Brave" on same subnet
	brave := chrome
	brave.CanvasHash = "dda154ac"
	brave.AudioHash = "a54d6f0d"
	brave.WebGLRenderer = "Brave"
	ch3, _ := eng.IssueChallenge(ctx)
	col3, err := eng.Collect(ctx, domain.CollectRequest{Nonce: ch3.Nonce, Signals: brave}, "197.232.10.5", "")
	if err != nil {
		t.Fatalf("Collect Brave: %v", err)
	}
	if col3.VisitorID != col1.VisitorID {
		t.Fatalf("expected Brave to match Chrome visitor %s, got %s", col1.VisitorID, col3.VisitorID)
	}
}
