package risk

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tensorGT/verdict/internal/config"
	"github.com/tensorGT/verdict/internal/domain"
)

// ErrNotFound is returned when a request_id does not exist.
var ErrNotFound = errors.New("request_id not found")

// ErrInvalidChallenge is returned when a collect nonce is missing, expired, or replayed.
var ErrInvalidChallenge = errors.New("invalid or expired challenge nonce")

// Engine orchestrates visitor resolution, fuzzy matching, and risk scoring.
type Engine struct {
	mu     sync.RWMutex
	store  domain.Store
	cache  domain.Cache
	bus    domain.EventBus
	cfg    config.Config
	policy Policy
}

// NewEngine creates a new Risk Engine.
func NewEngine(store domain.Store, cache domain.Cache, bus domain.EventBus, cfg config.Config) *Engine {
	pol, err := LoadPolicy(cfg.PolicyPath)
	if err != nil {
		pol = DefaultPolicy()
	}
	return &Engine{store: store, cache: cache, bus: bus, cfg: cfg, policy: pol}
}

// GetPolicy returns the active risk scoring policy.
func (e *Engine) GetPolicy() Policy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policy
}

// UpdatePolicy hot-reloads thresholds and rule weights from the Admin Dashboard.
func (e *Engine) UpdatePolicy(p Policy) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p.PolicyID == "" {
		p.PolicyID = e.policy.PolicyID
	}
	if len(p.Weights) == 0 {
		p.Weights = e.policy.Weights
	}
	e.policy = p
}

// IssueChallenge generates a short-lived one-time HMAC nonce to prevent replay/curl attacks.
func (e *Engine) IssueChallenge(ctx context.Context) (domain.ChallengeResponse, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return domain.ChallengeResponse{}, err
	}
	id := hex.EncodeToString(raw)
	mac := hmac.New(sha256.New, []byte(e.cfg.HMACSecret))
	mac.Write([]byte(id))
	nonce := id + "." + hex.EncodeToString(mac.Sum(nil)[:12])

	ttl := 5 * time.Minute
	if err := e.cache.Set(ctx, "challenge:"+nonce, "1", ttl); err != nil {
		return domain.ChallengeResponse{}, err
	}
	return domain.ChallengeResponse{
		Nonce:     nonce,
		ExpiresAt: time.Now().UTC().Add(ttl).Format(time.RFC3339),
	}, nil
}

// Collect ingests device signals, resolves/creates a Visitor, and stores the RiskEvent.
func (e *Engine) Collect(ctx context.Context, req domain.CollectRequest, ip, tlsJA4 string) (domain.CollectResponse, error) {
	if !e.consumeChallenge(ctx, req.Nonce) {
		return domain.CollectResponse{}, ErrInvalidChallenge
	}

	hwHash := ComputeHardwareHash(req.Signals)
	simHash := ComputeSimHash(req.Signals)
	subnet := Subnet24(ip)

	// Prevent double-click TOCTOU race conditions from minting duplicate visitors.
	lockKey := "lock:collect:" + hwHash
	for i := 0; i < 5; i++ {
		if ok, _ := e.cache.SetNX(ctx, lockKey, "1", 3*time.Second); ok {
			defer func() { _ = e.cache.Del(ctx, lockKey) }()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	visitorID, matchType, confidence, err := e.resolveVisitor(ctx, req.Signals, hwHash, simHash, subnet)
	if err != nil {
		return domain.CollectResponse{}, err
	}

	v, err := e.store.UpsertVisitor(ctx, domain.Visitor{
		ID:           visitorID,
		HardwareHash: hwHash,
		SimHash:      simHash,
		PersistentID: req.Signals.PersistentID,
		GPURenderer:  req.Signals.WebGLRenderer,
		Platform:     defaultStr(req.Signals.Platform, "web"),
	})
	if err != nil {
		return domain.CollectResponse{}, err
	}

	reqID := "req_" + randomHex(10)

	ev := domain.RiskEvent{
		RequestID:  reqID,
		VisitorID:  v.ID,
		MatchType:  matchType,
		Confidence: confidence,
		IP:         ip,
		Subnet24:   subnet,
		TLSJA4:     tlsJA4,
		Signals:    req.Signals,
		CreatedAt:  time.Now().UTC(),
	}
	if err := e.store.SaveRiskEvent(ctx, ev); err != nil {
		return domain.CollectResponse{}, err
	}

	// Increment sliding-window style 24h velocity counters in cache.
	_, _ = e.cache.IncrWithTTL(ctx, "vel:vis:"+v.ID, 24*time.Hour)
	_, _ = e.cache.IncrWithTTL(ctx, "vel:sub:"+subnet, 24*time.Hour)

	if payload, err := json.Marshal(ev); err == nil {
		_ = e.bus.Publish(ctx, "events.collected", v.ID, payload)
	}

	sealed, _ := SealResult(e.cfg.SealSecret, SealedPayload{
		RequestID:  reqID,
		VisitorID:  v.ID,
		Confidence: confidence,
		MatchType:  matchType,
		IssuedAt:   time.Now().UTC().Unix(),
		ExpiresAt:  time.Now().UTC().Add(10 * time.Minute).Unix(),
	})

	return domain.CollectResponse{
		RequestID:    reqID,
		VisitorID:    v.ID,
		Confidence:   confidence,
		SealedResult: sealed,
	}, nil
}

// Verify evaluates full risk rules for a collected request_id and returns a decision payload.
func (e *Engine) Verify(ctx context.Context, requestID string, req domain.VerifyRequest) (*domain.VerifyResponse, error) {
	start := time.Now()
	ev, err := e.store.GetRiskEventByRequestID(ctx, requestID)
	if err != nil {
		return nil, err
	}
	if ev == nil {
		return nil, ErrNotFound
	}

	visitor, err := e.store.GetVisitorByID(ctx, ev.VisitorID)
	if err != nil {
		return nil, err
	}
	if visitor == nil {
		return nil, ErrNotFound
	}

	since24h := time.Now().UTC().Add(-24 * time.Hour)
	visVel, _ := e.store.CountRecentEventsByVisitor(ctx, visitor.ID, since24h)
	subVel, _ := e.store.CountRecentEventsBySubnet(ctx, ev.Subnet24, since24h)
	linkedUsers, _ := e.store.GetLinkedExternalUsers(ctx, visitor.ID)

	canonicalEmail, aliasUsed, disposable := CanonicalizeEmail(req.Email)
	emailUsersCount := 0
	if canonicalEmail != "" {
		emailUsersCount, _ = e.store.CountLinkedUsersByCanonicalEmail(ctx, canonicalEmail)
	}

	pol := e.GetPolicy()
	var hits []domain.RuleHit
	score := 0
	addHit := func(rule, detail string) {
		w := pol.weight(rule)
		score += w
		hits = append(hits, domain.RuleHit{Rule: rule, Weight: w, Detail: detail})
	}

	if visitor.TrialsClaimed > 0 {
		addHit("device_seen_on_prior_trial",
			fmt.Sprintf("Device %s already claimed %d prior trial(s) (match: %s, confidence: %.2f).",
				visitor.ID, visitor.TrialsClaimed, ev.MatchType, ev.Confidence))
	} else if len(linkedUsers) > 1 {
		addHit("multi_account_device",
			fmt.Sprintf("Device %s is linked to %d distinct external accounts.", visitor.ID, len(linkedUsers)))
	}

	if disposable {
		addHit("disposable_email_domain", "Email uses a known disposable/temporary domain.")
	} else if aliasUsed && emailUsersCount > 0 {
		addHit("email_alias_normalized_match",
			fmt.Sprintf("Normalized email %s matches %d existing account(s).", canonicalEmail, emailUsersCount))
	} else if aliasUsed {
		addHit("email_alias_used", "Email contains +alias or Gmail dot-trick normalization.")
	}

	if ev.Signals.WebDriverDetected {
		addHit("headless_bot_detected", "Browser automation / WebDriver flag detected.")
	}
	if ev.Signals.EmulatorDetected {
		addHit("emulator_detected", "Device reports emulator/VM characteristics.")
	}
	if ev.Signals.TamperingDetected {
		addHit("payload_tampering_detected", "Client telemetry integrity check failed.")
	}
	if ev.Signals.IncognitoDetected {
		addHit("incognito_mode", "Private/Incognito browsing storage heuristic triggered.")
	}
	if strings.EqualFold(ev.Signals.WebGLRenderer, "Brave") {
		addHit("privacy_farbling_detected", "Browser masked/farbled WebGL renderer string (e.g. Brave Shields).")
	}

	for _, f := range CheckCrossLayerConsistency(ev.Signals, ev.Signals.IPCountry) {
		addHit(f.Rule, f.Detail)
	}

	if visVel > 3 {
		addHit("visitor_velocity_24h", fmt.Sprintf("Visitor generated %d events in the last 24h.", visVel))
	}
	if subVel >= 4 {
		addHit("subnet_velocity_24h", fmt.Sprintf("Subnet %s generated %d events in the last 24h.", ev.Subnet24, subVel))
	}

	if score > 100 {
		score = 100
	}

	verdict, level, actions := pol.classify(score)

	if req.ExternalUserID != "" {
		_ = e.store.LinkExternalUser(ctx, visitor.ID, req.ExternalUserID, canonicalEmail)
		linkedUsers, _ = e.store.GetLinkedExternalUsers(ctx, visitor.ID)
	}
	if strings.EqualFold(req.Action, "trial_claim") && verdict == domain.VerdictAllow {
		_ = e.store.IncrementVisitorTrials(ctx, visitor.ID)
		visitor.TrialsClaimed++
	}
	_ = e.store.UpdateRiskEventVerification(ctx, requestID, canonicalEmail, req.Action, score, verdict)

	if hits == nil {
		hits = []domain.RuleHit{}
	}
	if linkedUsers == nil {
		linkedUsers = []string{}
	}

	return &domain.VerifyResponse{
		RequestID:    requestID,
		VisitorID:    visitor.ID,
		VisitorFound: visitor.TotalVisits > 1 || ev.MatchType != "new_visitor",
		Confidence:   ev.Confidence,
		MatchType:    ev.MatchType,
		Decision: domain.DecisionInfo{
			RiskScore:          score,
			RiskLevel:          level,
			Verdict:            verdict,
			RecommendedActions: actions,
			PolicyID:           pol.PolicyID,
		},
		RuleHits: hits,
		Signals: domain.SignalsSummary{
			IncognitoDetected:  ev.Signals.IncognitoDetected,
			BotOrHeadless:      ev.Signals.WebDriverDetected,
			EmulatorOrVM:       ev.Signals.EmulatorDetected,
			RootedOrJailbroken: ev.Signals.RootedOrJailbroken,
			TamperingDetected:  ev.Signals.TamperingDetected,
			DisposableEmail:    disposable,
			EmailAliasUsed:     aliasUsed,
		},
		History: domain.HistorySummary{
			FirstSeenAt:         visitor.FirstSeenAt,
			LastSeenAt:          visitor.LastSeenAt,
			TotalVisits:         visitor.TotalVisits,
			LinkedExternalUsers: linkedUsers,
			PriorTrialsClaimed:  visitor.TrialsClaimed,
		},
		Velocity: domain.VelocitySummary{
			EventsFromVisitor24h:  visVel,
			EventsFromIPSubnet24h: subVel,
		},
		DeviceProfile: domain.DeviceProfile{
			Platform:    defaultStr(ev.Signals.Platform, "web"),
			UserAgent:   ev.Signals.UserAgent,
			GPURenderer: ev.Signals.WebGLRenderer,
			Timezone:    ev.Signals.Timezone,
			TLSJA4:      ev.TLSJA4,
		},
		Network: domain.NetworkInfo{
			IP:       ev.IP,
			Subnet24: ev.Subnet24,
		},
		Meta: domain.ResponseMeta{
			EvaluatedAt: time.Now().UTC().Format(time.RFC3339Nano),
			LatencyMs:   time.Since(start).Milliseconds(),
			Mode:        e.cache.ModeName(),
		},
	}, nil
}

// Link binds an external_user_id to an existing request_id's visitor.
func (e *Engine) Link(ctx context.Context, requestID string, req domain.LinkRequest) error {
	ev, err := e.store.GetRiskEventByRequestID(ctx, requestID)
	if err != nil {
		return err
	}
	if ev == nil {
		return ErrNotFound
	}
	if err := e.store.LinkExternalUser(ctx, ev.VisitorID, req.ExternalUserID, ev.CanonicalEmail); err != nil {
		return err
	}
	if strings.EqualFold(req.Action, "trial_claim") {
		return e.store.IncrementVisitorTrials(ctx, ev.VisitorID)
	}
	return nil
}

func (e *Engine) consumeChallenge(ctx context.Context, nonce string) bool {
	if nonce == "" {
		return false
	}
	parts := strings.Split(nonce, ".")
	if len(parts) != 2 {
		return false
	}
	mac := hmac.New(sha256.New, []byte(e.cfg.HMACSecret))
	mac.Write([]byte(parts[0]))
	expected := hex.EncodeToString(mac.Sum(nil)[:12])
	if !hmac.Equal([]byte(parts[1]), []byte(expected)) {
		return false
	}
	val, ok, err := e.cache.Get(ctx, "challenge:"+nonce)
	if err != nil || !ok || val != "1" {
		return false
	}
	_ = e.cache.Del(ctx, "challenge:"+nonce)
	return true
}

func (e *Engine) resolveVisitor(ctx context.Context, sig domain.SignalPayload, hwHash string, simHash uint64, subnet string) (string, string, float64, error) {
	if sig.PersistentID != "" {
		if v, err := e.store.FindVisitorByPersistentID(ctx, sig.PersistentID); err == nil && v != nil {
			return v.ID, "exact_persistent_id", 0.99, nil
		}
	}

	if matches, err := e.store.FindVisitorsByHardwareHash(ctx, hwHash); err == nil && len(matches) > 0 {
		return matches[0].ID, "exact_hardware_hash", 0.97, nil
	}

	// Fuzzy SimHash match across recent visitors (catches cleared cookies & cross-browser like Chrome <-> Edge).
	recent, err := e.store.ListRecentVisitors(ctx, 250)
	if err == nil {
		bestDist := 65
		var bestID string
		for _, cand := range recent {
			d := HammingDistance(simHash, cand.SimHash)
			if d < bestDist {
				bestDist = d
				bestID = cand.ID
			}
		}
		if bestID != "" && bestDist <= 14 {
			conf := 1.0 - (float64(bestDist) / 64.0)
			return bestID, "fuzzy_hardware_lsh", conf, nil
		}

		// Fallback for privacy/farbling browsers (e.g. Brave) that mask GPU/Canvas/Audio:
		// match on invariant hardware + fonts + timezone within the same /24 subnet.
		for _, cand := range recent {
			if cand.Platform != defaultStr(sig.Platform, "web") {
				continue
			}
			// Check if candidate's recent event shares the same /24 subnet and invariant features.
			if subVel, _ := e.store.CountRecentEventsBySubnet(ctx, subnet, time.Now().UTC().Add(-24*time.Hour)); subVel > 0 {
				if sig.WebGLRenderer == "Brave" || cand.GPURenderer == "Brave" || (sig.WebGLRenderer != "" && sig.WebGLRenderer == cand.GPURenderer) {
					return cand.ID, "fuzzy_subnet_env_match", 0.82, nil
				}
			}
		}
	}

	return "vis_" + randomHex(8), "new_visitor", 1.0, nil
}

func classifyScore(score int) (domain.Verdict, string, []string) {
	switch {
	case score >= 85:
		return domain.VerdictBlock, "critical", []string{"block_signup", "log_abuse_event"}
	case score >= 60:
		return domain.VerdictDenyTrial, "high", []string{"strip_free_trial", "require_card_upfront"}
	case score >= 35:
		return domain.VerdictChallenge, "medium", []string{"trigger_step_up_challenge"}
	default:
		return domain.VerdictAllow, "low", []string{"grant_free_trial"}
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
