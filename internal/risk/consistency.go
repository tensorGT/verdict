package risk

import (
	"fmt"
	"strings"

	"github.com/tensorGT/verdict/internal/domain"
)

// ConsistencyFinding represents a cross-layer spoofing or mismatch signal.
type ConsistencyFinding struct {
	Rule   string
	Detail string
}

var countryTimezonePrefixes = map[string]string{
	"KE": "Africa/Nairobi",
	"NG": "Africa/Lagos",
	"ZA": "Africa/Johannesburg",
	"US": "America/",
	"CA": "America/",
	"GB": "Europe/London",
	"DE": "Europe/Berlin",
	"FR": "Europe/Paris",
	"IN": "Asia/Kolkata",
	"JP": "Asia/Tokyo",
	"AU": "Australia/",
}

// CheckCrossLayerConsistency detects mismatches between JS-reported signals and hardware/edge headers.
func CheckCrossLayerConsistency(sig domain.SignalPayload, ipCountry string) []ConsistencyFinding {
	var findings []ConsistencyFinding

	ua := strings.ToLower(sig.UserAgent)
	gpu := strings.ToLower(sig.WebGLRenderer)
	osPlat := strings.ToLower(sig.OSPlatform)

	// 1. User-Agent vs GPU / OS Platform spoofing
	if (strings.Contains(ua, "iphone") || strings.Contains(ua, "macintosh")) &&
		(strings.Contains(gpu, "direct3d") || strings.Contains(osPlat, "win32")) {
		findings = append(findings, ConsistencyFinding{
			Rule:   "cross_layer_os_ua_mismatch",
			Detail: fmt.Sprintf("User-Agent claims Apple device, but GPU/OS reports Windows (%s / %s).", sig.WebGLRenderer, sig.OSPlatform),
		})
	} else if strings.Contains(ua, "windows") && strings.Contains(osPlat, "linux") && !strings.Contains(ua, "android") {
		findings = append(findings, ConsistencyFinding{
			Rule:   "cross_layer_os_ua_mismatch",
			Detail: "User-Agent claims Windows, but navigator.platform reports Linux.",
		})
	}

	// 2. Edge IP Country vs Browser Timezone
	cc := strings.ToUpper(strings.TrimSpace(ipCountry))
	if cc != "" && sig.Timezone != "" {
		if expectedPrefix, ok := countryTimezonePrefixes[cc]; ok {
			if !strings.HasPrefix(sig.Timezone, expectedPrefix) {
				findings = append(findings, ConsistencyFinding{
					Rule:   "cross_layer_tz_country_mismatch",
					Detail: fmt.Sprintf("Edge IP country is %s, but browser timezone is %s.", cc, sig.Timezone),
				})
			}
		}
	}

	// 3. Behavioral bot check (only when behavioral sampling was active)
	if sig.BehavioralSampled && sig.KeystrokeVariance == 0 && sig.MouseEntropy == 0 {
		findings = append(findings, ConsistencyFinding{
			Rule:   "low_behavioral_entropy",
			Detail: "Zero keystroke variance and mouse entropy recorded during interactive session.",
		})
	}

	return findings
}
