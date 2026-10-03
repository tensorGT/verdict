package domain

import "time"

// Verdict represents the risk decision returned to the calling backend.
type Verdict string

const (
	VerdictAllow     Verdict = "allow"
	VerdictChallenge Verdict = "challenge"
	VerdictDenyTrial Verdict = "deny_trial"
	VerdictBlock     Verdict = "block"
)

// SignalPayload holds multi-layer device, browser/mobile, and behavioral telemetry.
type SignalPayload struct {
	Platform            string   `json:"platform"`
	OSPlatform          string   `json:"os_platform,omitempty"`
	UserAgent           string   `json:"user_agent"`
	PersistentID        string   `json:"persistent_id"`
	CanvasHash          string   `json:"canvas_hash"`
	WebGLVendor         string   `json:"webgl_vendor"`
	WebGLRenderer       string   `json:"webgl_renderer"`
	WebGLHash           string   `json:"webgl_hash"`
	AudioHash           string   `json:"audio_hash"`
	HardwareConcurrency int      `json:"hardware_concurrency"`
	DeviceMemory        float64  `json:"device_memory"`
	ScreenWidth         int      `json:"screen_width"`
	ScreenHeight        int      `json:"screen_height"`
	DevicePixelRatio    float64  `json:"device_pixel_ratio"`
	ColorDepth          int      `json:"color_depth"`
	MaxTouchPoints      int      `json:"max_touch_points"`
	MediaDevicesCount   int      `json:"media_devices_count"`
	FontsHash           string   `json:"fonts_hash"`
	Timezone            string   `json:"timezone"`
	Languages           []string `json:"languages"`
	IncognitoDetected   bool     `json:"incognito_detected"`
	WebDriverDetected   bool     `json:"webdriver_detected"`
	EmulatorDetected    bool     `json:"emulator_detected"`
	RootedOrJailbroken  bool     `json:"rooted_or_jailbroken"`
	TamperingDetected   bool     `json:"tampering_detected"`
	BehavioralSampled   bool     `json:"behavioral_sampled,omitempty"`
	KeystrokeVariance   float64  `json:"keystroke_variance"`
	MouseEntropy        float64  `json:"mouse_entropy"`
	IPCountry           string   `json:"ip_country,omitempty"`
}

// ChallengeResponse is returned by GET /v1/challenge.
type ChallengeResponse struct {
	Nonce     string `json:"nonce"`
	ExpiresAt string `json:"expires_at"`
}

// CollectRequest is submitted by the client SDK to POST /v1/collect.
type CollectRequest struct {
	Nonce   string        `json:"nonce"`
	Signals SignalPayload `json:"signals"`
}

// CollectResponse is returned to the client SDK after collection.
type CollectResponse struct {
	RequestID    string  `json:"request_id"`
	VisitorID    string  `json:"visitor_id"`
	Confidence   float64 `json:"confidence"`
	SealedResult string  `json:"sealed_result,omitempty"`
}

// VerifyRequest is sent by the customer's backend to POST /v1/events/{request_id}/verify.
type VerifyRequest struct {
	Email          string `json:"email,omitempty"`
	ExternalUserID string `json:"external_user_id,omitempty"`
	Action         string `json:"action,omitempty"`
}

// LinkRequest binds an external_user_id to a collected request/visitor.
type LinkRequest struct {
	ExternalUserID string `json:"external_user_id"`
	Action         string `json:"action,omitempty"`
}

// RuleHit explains a single scoring rule that contributed to the risk score.
type RuleHit struct {
	Rule   string `json:"rule"`
	Weight int    `json:"weight"`
	Detail string `json:"detail"`
}

// DecisionInfo summarizes the final risk verdict and recommended actions.
type DecisionInfo struct {
	RiskScore          int      `json:"risk_score"`
	RiskLevel          string   `json:"risk_level"`
	Verdict            Verdict  `json:"verdict"`
	RecommendedActions []string `json:"recommended_actions"`
	PolicyID           string   `json:"policy_id"`
}

// SignalsSummary exposes high-level boolean risk flags.
type SignalsSummary struct {
	IncognitoDetected  bool `json:"incognito_detected"`
	BotOrHeadless      bool `json:"bot_or_headless"`
	EmulatorOrVM       bool `json:"emulator_or_vm"`
	RootedOrJailbroken bool `json:"rooted_or_jailbroken"`
	TamperingDetected  bool `json:"tampering_detected"`
	DisposableEmail    bool `json:"disposable_email"`
	EmailAliasUsed     bool `json:"email_alias_used"`
	VPNOrProxy         bool `json:"vpn_or_proxy"`
	DatacenterIP       bool `json:"datacenter_ip"`
}

// HistorySummary captures historical activity for a matched visitor.
type HistorySummary struct {
	FirstSeenAt          time.Time `json:"first_seen_at"`
	LastSeenAt           time.Time `json:"last_seen_at"`
	TotalVisits          int       `json:"total_visits"`
	LinkedExternalUsers  []string  `json:"linked_external_user_ids"`
	PriorTrialsClaimed   int       `json:"prior_trials_claimed"`
}

// VelocitySummary captures recent request rates for the visitor and IP subnet.
type VelocitySummary struct {
	EventsFromVisitor24h  int `json:"events_from_visitor_24h"`
	EventsFromIPSubnet24h int `json:"events_from_ip_subnet_24h"`
}

// DeviceProfile summarizes the device characteristics.
type DeviceProfile struct {
	Platform    string `json:"platform"`
	UserAgent   string `json:"user_agent"`
	GPURenderer string `json:"gpu_renderer"`
	Timezone    string `json:"timezone"`
	TLSJA4      string `json:"tls_ja4,omitempty"`
}

// NetworkInfo summarizes edge network metadata.
type NetworkInfo struct {
	IP       string `json:"ip"`
	Subnet24 string `json:"subnet_24"`
}

// ResponseMeta captures evaluation timing and runtime mode.
type ResponseMeta struct {
	EvaluatedAt string `json:"evaluated_at"`
	LatencyMs   int64  `json:"latency_ms"`
	Mode        string `json:"mode"`
}

// VerifyResponse is the authoritative decision payload returned to business backends.
type VerifyResponse struct {
	RequestID     string         `json:"request_id"`
	VisitorID     string         `json:"visitor_id"`
	VisitorFound  bool           `json:"visitor_found"`
	Confidence    float64        `json:"confidence"`
	MatchType     string         `json:"match_type"`
	Decision      DecisionInfo   `json:"decision"`
	RuleHits      []RuleHit      `json:"rule_hits"`
	Signals       SignalsSummary `json:"signals"`
	History       HistorySummary `json:"history"`
	Velocity      VelocitySummary `json:"velocity"`
	DeviceProfile DeviceProfile  `json:"device_profile"`
	Network       NetworkInfo    `json:"network"`
	Meta          ResponseMeta   `json:"meta"`
}

// Visitor represents a persisted device/visitor profile.
type Visitor struct {
	ID            string
	HardwareHash  string
	SimHash       uint64
	PersistentID  string
	GPURenderer   string
	Platform      string
	FirstSeenAt   time.Time
	LastSeenAt    time.Time
	TotalVisits   int
	TrialsClaimed int
}

// RiskEvent represents a single /v1/collect evaluation record.
type RiskEvent struct {
	RequestID     string
	VisitorID     string
	MatchType     string
	Confidence    float64
	IP            string
	Subnet24      string
	TLSJA4        string
	CanonicalEmail string
	Action        string
	RiskScore     int
	Verdict       Verdict
	Signals       SignalPayload
	CreatedAt     time.Time
}
