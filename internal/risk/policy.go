package risk

import (
	"encoding/json"
	"os"

	"github.com/tensorGT/verdict/internal/domain"
)

// Policy defines configurable rule weights and verdict thresholds.
type Policy struct {
	PolicyID           string         `json:"policy_id"`
	ChallengeThreshold int            `json:"challenge_threshold"`
	DenyTrialThreshold int            `json:"deny_trial_threshold"`
	BlockThreshold     int            `json:"block_threshold"`
	Weights            map[string]int `json:"weights"`
}

// DefaultPolicy returns the built-in Phase 2 scoring policy.
func DefaultPolicy() Policy {
	return Policy{
		PolicyID:           "pol_default_phase2_v1",
		ChallengeThreshold: 35,
		DenyTrialThreshold: 60,
		BlockThreshold:     85,
		Weights: map[string]int{
			"device_seen_on_prior_trial":    45,
			"multi_account_device":          35,
			"disposable_email_domain":       35,
			"email_alias_normalized_match":  25,
			"email_alias_used":              10,
			"headless_bot_detected":         40,
			"emulator_detected":             35,
			"payload_tampering_detected":    30,
			"cross_layer_os_ua_mismatch":    25,
			"cross_layer_tz_country_mismatch": 15,
			"low_behavioral_entropy":        15,
			"incognito_mode":                10,
			"privacy_farbling_detected":     10,
			"subnet_prior_trial_24h":        25,
			"visitor_velocity_24h":          20,
			"subnet_velocity_24h":           15,
		},
	}
}

// LoadPolicy loads a JSON policy file if path is set, otherwise returns DefaultPolicy.
func LoadPolicy(path string) (Policy, error) {
	p := DefaultPolicy()
	if path == "" {
		return p, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	var custom Policy
	if err := json.Unmarshal(b, &custom); err != nil {
		return p, err
	}
	if custom.PolicyID != "" {
		p.PolicyID = custom.PolicyID
	}
	if custom.ChallengeThreshold > 0 {
		p.ChallengeThreshold = custom.ChallengeThreshold
	}
	if custom.DenyTrialThreshold > 0 {
		p.DenyTrialThreshold = custom.DenyTrialThreshold
	}
	if custom.BlockThreshold > 0 {
		p.BlockThreshold = custom.BlockThreshold
	}
	for k, w := range custom.Weights {
		p.Weights[k] = w
	}
	return p, nil
}

func (p Policy) weight(rule string) int {
	if w, ok := p.Weights[rule]; ok {
		return w
	}
	return 10
}

func (p Policy) classify(score int) (domain.Verdict, string, []string) {
	switch {
	case score >= p.BlockThreshold:
		return domain.VerdictBlock, "critical", []string{"block_signup", "log_abuse_event"}
	case score >= p.DenyTrialThreshold:
		return domain.VerdictDenyTrial, "high", []string{"strip_free_trial", "require_card_upfront"}
	case score >= p.ChallengeThreshold:
		return domain.VerdictChallenge, "medium", []string{"trigger_step_up_challenge"}
	default:
		return domain.VerdictAllow, "low", []string{"grant_free_trial"}
	}
}
