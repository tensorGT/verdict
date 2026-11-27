package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/tensorGT/verdict/internal/activity"
	"github.com/tensorGT/verdict/internal/config"
	"github.com/tensorGT/verdict/internal/domain"
	"github.com/tensorGT/verdict/internal/observability"
	"github.com/tensorGT/verdict/internal/risk"
)

type demoUser struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	Password    string `json:"password"`
	HasTrial    bool   `json:"has_trial"`
	VisitorID   string `json:"visitor_id"`
}

// Server exposes the HTTP REST API, Admin API, SSE Stream, Metrics, Web SDK, and App UI.
type Server struct {
	engine  *risk.Engine
	cache   domain.Cache
	cfg     config.Config
	metrics *observability.Metrics
	actLog  *activity.Logger
	mux     *http.ServeMux

	usersMu sync.Mutex
	users   map[string]demoUser
}

// NewServer creates and wires all HTTP routes.
func NewServer(engine *risk.Engine, cache domain.Cache, cfg config.Config, webFS fs.FS, metrics *observability.Metrics, actLog *activity.Logger) *Server {
	s := &Server{
		engine:  engine,
		cache:   cache,
		cfg:     cfg,
		metrics: metrics,
		actLog:  actLog,
		mux:     http.NewServeMux(),
		users:   make(map[string]demoUser),
	}
	s.routes(webFS)
	return s
}

func (s *Server) Handler() http.Handler {
	return withCORS(s.mux)
}

func (s *Server) routes(webFS fs.FS) {
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /readyz", s.handleReady)
	if s.metrics != nil {
		s.mux.HandleFunc("GET /metrics", s.metrics.Handler)
	}

	s.mux.HandleFunc("GET /v1/challenge", s.handleChallenge)
	s.mux.HandleFunc("POST /v1/collect", s.handleCollect)
	s.mux.HandleFunc("POST /v1/events/{request_id}/verify", s.requireSecretKey(s.handleVerify))
	s.mux.HandleFunc("POST /v1/events/{request_id}/link", s.requireSecretKey(s.handleLink))

	// Admin & Live Observability routes
	s.mux.HandleFunc("GET /v1/admin/policy", s.handleGetPolicy)
	s.mux.HandleFunc("PUT /v1/admin/policy", s.handleUpdatePolicy)
	s.mux.HandleFunc("GET /v1/admin/logs", s.handleAdminLogs)
	s.mux.HandleFunc("GET /v1/stream", s.handleSSEStream)

	// Interactive App routes (Signup, Login, Free Trial)
	s.mux.HandleFunc("POST /v1/app/signup", s.handleAppSignup)
	s.mux.HandleFunc("POST /v1/app/login", s.handleAppLogin)
	s.mux.HandleFunc("POST /v1/app/claim-trial", s.handleAppClaimTrial)

	if webFS != nil {
		fileServer := http.FileServer(http.FS(webFS))
		s.mux.Handle("GET /sdk/", fileServer)
		s.mux.Handle("GET /demo/", fileServer)
		s.mux.Handle("GET /app/", fileServer)
		s.mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/app/signup.html", http.StatusFound)
				return
			}
			http.NotFound(w, r)
		})
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handleReady(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ready",
		"mode":   s.cache.ModeName(),
		"dev":    s.cfg.IsDevFallback(),
	})
}

func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request) {
	resp, err := s.engine.IssueChallenge(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue challenge")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCollect(w http.ResponseWriter, r *http.Request) {
	var req domain.CollectRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if req.Signals.UserAgent == "" {
		req.Signals.UserAgent = r.UserAgent()
	}

	ip := extractClientIP(r)
	tlsJA4 := r.Header.Get("X-JA4-Fingerprint")
	if cc := r.Header.Get("CF-IPCountry"); cc != "" {
		req.Signals.IPCountry = cc
	} else if cc := r.Header.Get("X-IP-Country"); cc != "" {
		req.Signals.IPCountry = cc
	}

	resp, err := s.engine.Collect(r.Context(), req, ip, tlsJA4)
	if errors.Is(err, risk.ErrInvalidChallenge) {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to collect signals")
		return
	}
	if s.metrics != nil {
		s.metrics.CollectTotal.Add(1)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	reqID := r.PathValue("request_id")
	var req domain.VerifyRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
	}

	resp, err := s.engine.Verify(r.Context(), reqID, req)
	if errors.Is(err, risk.ErrNotFound) {
		writeError(w, http.StatusNotFound, "request_id not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "verification failed")
		return
	}
	if s.metrics != nil {
		s.metrics.RecordVerdict(string(resp.Decision.Verdict))
	}
	if s.actLog != nil {
		s.actLog.Log(activity.Entry{
			Event:      "verify",
			Email:      req.Email,
			UserID:     req.ExternalUserID,
			VisitorID:  resp.VisitorID,
			RequestID:  reqID,
			RiskScore:  resp.Decision.RiskScore,
			Verdict:    string(resp.Decision.Verdict),
			Allowed:    resp.Decision.Verdict != domain.VerdictBlock,
			TrialGrant: resp.Decision.Verdict == domain.VerdictAllow && strings.EqualFold(req.Action, "trial_claim"),
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleLink(w http.ResponseWriter, r *http.Request) {
	reqID := r.PathValue("request_id")
	var req domain.LinkRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil || req.ExternalUserID == "" {
		writeError(w, http.StatusBadRequest, "external_user_id is required")
		return
	}
	err := s.engine.Link(r.Context(), reqID, req)
	if errors.Is(err, risk.ErrNotFound) {
		writeError(w, http.StatusNotFound, "request_id not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to link user")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"linked": true, "request_id": reqID})
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.GetPolicy())
}

func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	var pol risk.Policy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&pol); err != nil {
		writeError(w, http.StatusBadRequest, "invalid policy JSON")
		return
	}
	s.engine.UpdatePolicy(pol)
	if s.actLog != nil {
		s.actLog.Log(activity.Entry{
			Event:   "admin.policy_updated",
			Allowed: true,
			Detail:  fmt.Sprintf("challenge=%d deny_trial=%d block=%d", pol.ChallengeThreshold, pol.DenyTrialThreshold, pol.BlockThreshold),
		})
	}
	writeJSON(w, http.StatusOK, s.engine.GetPolicy())
}

func (s *Server) handleAdminLogs(w http.ResponseWriter, _ *http.Request) {
	if s.actLog == nil {
		writeJSON(w, http.StatusOK, []activity.Entry{})
		return
	}
	writeJSON(w, http.StatusOK, s.actLog.ReadRecent(100))
}

func (s *Server) handleSSEStream(w http.ResponseWriter, r *http.Request) {
	if s.actLog == nil {
		http.Error(w, "activity logger disabled", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	ch := s.actLog.Subscribe()
	defer s.actLog.Unsubscribe(ch)

	for {
		select {
		case <-r.Context().Done():
			return
		case entry := <-ch:
			b, _ := json.Marshal(entry)
			fmt.Fprintf(w, "data: %s\n\n", b)
			flusher.Flush()
		}
	}
}

func (s *Server) handleAppSignup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RequestID string `json:"request_id"`
		Email     string `json:"email"`
		Password  string `json:"password"`
		WantTrial bool   `json:"want_trial"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil || body.Email == "" || body.RequestID == "" {
		writeError(w, http.StatusBadRequest, "request_id and email are required")
		return
	}

	action := "signup"
	if body.WantTrial {
		action = "trial_claim"
	}
	uid := "usr_" + strings.ReplaceAll(strings.ToLower(body.Email), "@", "_")

	resp, err := s.engine.Verify(r.Context(), body.RequestID, domain.VerifyRequest{
		Email:          body.Email,
		ExternalUserID: uid,
		Action:         action,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request_id")
		return
	}
	if s.metrics != nil {
		s.metrics.RecordVerdict(string(resp.Decision.Verdict))
	}

	verdict := resp.Decision.Verdict
	allowed := verdict != domain.VerdictBlock && verdict != domain.VerdictChallenge
	trialGranted := body.WantTrial && verdict == domain.VerdictAllow

	if allowed {
		s.usersMu.Lock()
		s.users[strings.ToLower(body.Email)] = demoUser{
			ID:        uid,
			Email:     body.Email,
			Password:  body.Password,
			HasTrial:  trialGranted,
			VisitorID: resp.VisitorID,
		}
		s.usersMu.Unlock()
	}

	if s.actLog != nil {
		s.actLog.Log(activity.Entry{
			Event:      "app.signup",
			Email:      body.Email,
			UserID:     uid,
			VisitorID:  resp.VisitorID,
			RequestID:  body.RequestID,
			RiskScore:  resp.Decision.RiskScore,
			Verdict:    string(verdict),
			Allowed:    allowed,
			TrialGrant: trialGranted,
			Detail:     fmt.Sprintf("want_trial=%v", body.WantTrial),
		})
	}

	status := http.StatusOK
	if !allowed {
		status = http.StatusForbidden
	}
	writeJSON(w, status, map[string]any{
		"account_created": allowed,
		"trial_granted":   trialGranted,
		"user_id":         uid,
		"risk_evaluation": resp,
	})
}

func (s *Server) handleAppLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RequestID string `json:"request_id"`
		Email     string `json:"email"`
		Password  string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid payload")
		return
	}

	s.usersMu.Lock()
	u, exists := s.users[strings.ToLower(body.Email)]
	s.usersMu.Unlock()

	if !exists || u.Password != body.Password {
		if s.actLog != nil {
			s.actLog.Log(activity.Entry{Event: "app.login_failed", Email: body.Email, RequestID: body.RequestID, Allowed: false})
		}
		writeError(w, http.StatusUnauthorized, "invalid email or password")
		return
	}

	resp, _ := s.engine.Verify(r.Context(), body.RequestID, domain.VerifyRequest{
		Email:          body.Email,
		ExternalUserID: u.ID,
		Action:         "login",
	})
	score := 0
	verdict := "allow"
	visID := u.VisitorID
	if resp != nil {
		score = resp.Decision.RiskScore
		verdict = string(resp.Decision.Verdict)
		visID = resp.VisitorID
	}

	if s.actLog != nil {
		s.actLog.Log(activity.Entry{
			Event:      "app.login",
			Email:      body.Email,
			UserID:     u.ID,
			VisitorID:  visID,
			RequestID:  body.RequestID,
			RiskScore:  score,
			Verdict:    verdict,
			Allowed:    true,
			TrialGrant: u.HasTrial,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"logged_in":       true,
		"user":            u,
		"risk_evaluation": resp,
	})
}

func (s *Server) handleAppClaimTrial(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RequestID string `json:"request_id"`
		Email     string `json:"email"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil || body.RequestID == "" {
		writeError(w, http.StatusBadRequest, "request_id is required")
		return
	}

	resp, err := s.engine.Verify(r.Context(), body.RequestID, domain.VerifyRequest{
		Email:  body.Email,
		Action: "trial_claim",
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request_id")
		return
	}

	granted := resp.Decision.Verdict == domain.VerdictAllow
	if s.actLog != nil {
		s.actLog.Log(activity.Entry{
			Event:      "app.claim_trial",
			Email:      body.Email,
			VisitorID:  resp.VisitorID,
			RequestID:  body.RequestID,
			RiskScore:  resp.Decision.RiskScore,
			Verdict:    string(resp.Decision.Verdict),
			Allowed:    resp.Decision.Verdict != domain.VerdictBlock,
			TrialGrant: granted,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"trial_granted":   granted,
		"risk_evaluation": resp,
	})
}

func (s *Server) requireSecretKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-API-Key")
		if key == "" {
			key = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		}
		if key != s.cfg.SecretAPIKey {
			writeError(w, http.StatusUnauthorized, "missing or invalid secret API key")
			return
		}
		next(w, r)
	}
}

func extractClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if len(parts) > 0 {
			return strings.TrimSpace(parts[0])
		}
	}
	if xrip := r.Header.Get("X-Real-IP"); xrip != "" {
		return strings.TrimSpace(xrip)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-API-Key, Authorization, X-Public-Key")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
