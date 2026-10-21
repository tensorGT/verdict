package risk

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/bits"
	"net"
	"strings"

	"github.com/tensorGT/verdict/internal/domain"
)

var disposableDomains = map[string]struct{}{
	"mailinator.com":    {},
	"guerrillamail.com": {},
	"10minutemail.com":  {},
	"tempmail.com":      {},
	"yopmail.com":       {},
	"trashmail.com":     {},
	"sharklasers.com":   {},
	"dispostable.com":   {},
	"getnada.com":       {},
}

// ComputeHardwareHash builds a deterministic SHA-256 hash of core hardware & rendering signals.
func ComputeHardwareHash(s domain.SignalPayload) string {
	raw := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%.1f|%dx%d|%.2f|%d|%s",
		strings.ToLower(s.Platform),
		s.WebGLVendor,
		s.WebGLRenderer,
		s.WebGLHash,
		s.AudioHash,
		s.HardwareConcurrency,
		s.DeviceMemory,
		s.ScreenWidth,
		s.ScreenHeight,
		s.DevicePixelRatio,
		s.ColorDepth,
		s.FontsHash,
	)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ComputeSimHash computes a 64-bit locality-sensitive SimHash over weighted device features.
// Minor changes (e.g., browser update or switching Chrome <-> Firefox) keep Hamming distance small.
func ComputeSimHash(s domain.SignalPayload) uint64 {
	features := []struct {
		token  string
		weight int
	}{
		{"gpu:" + s.WebGLRenderer, 5},
		{"vendor:" + s.WebGLVendor, 3},
		{"cpu:" + fmt.Sprintf("%d", s.HardwareConcurrency), 3},
		{"mem:" + fmt.Sprintf("%.1f", s.DeviceMemory), 2},
		{"scr:" + fmt.Sprintf("%dx%d@%.1f", s.ScreenWidth, s.ScreenHeight, s.DevicePixelRatio), 4},
		{"tz:" + s.Timezone, 3},
		{"fonts:" + s.FontsHash, 4},
		{"audio:" + s.AudioHash, 3},
		{"canvas:" + s.CanvasHash, 2},
		{"touch:" + fmt.Sprintf("%d", s.MaxTouchPoints), 2},
		{"media:" + fmt.Sprintf("%d", s.MediaDevicesCount), 2},
		{"plat:" + strings.ToLower(s.Platform), 2},
	}

	var v [64]int
	for _, f := range features {
		if strings.HasSuffix(f.token, ":") || strings.HasSuffix(f.token, ":0") {
			continue
		}
		h := sha256.Sum256([]byte(f.token))
		u := binary.BigEndian.Uint64(h[:8])
		for i := 0; i < 64; i++ {
			if (u>>i)&1 == 1 {
				v[i] += f.weight
			} else {
				v[i] -= f.weight
			}
		}
	}

	var out uint64
	for i := 0; i < 64; i++ {
		if v[i] > 0 {
			out |= 1 << i
		}
	}
	return out
}

// HammingDistance returns the number of differing bits between two 64-bit SimHashes.
func HammingDistance(a, b uint64) int {
	return bits.OnesCount64(a ^ b)
}

// CanonicalizeEmail normalizes +aliases and Gmail dot-insensitivity and flags disposable domains.
func CanonicalizeEmail(raw string) (canonical string, aliasUsed bool, disposable bool) {
	raw = strings.TrimSpace(strings.ToLower(raw))
	parts := strings.Split(raw, "@")
	if len(parts) != 2 {
		return raw, false, false
	}
	local, dom := parts[0], parts[1]

	if idx := strings.IndexByte(local, '+'); idx != -1 {
		local = local[:idx]
		aliasUsed = true
	}

	if dom == "gmail.com" || dom == "googlemail.com" {
		dom = "gmail.com"
		noDots := strings.ReplaceAll(local, ".", "")
		if noDots != local {
			aliasUsed = true
		}
		local = noDots
	}

	_, disposable = disposableDomains[dom]
	return local + "@" + dom, aliasUsed, disposable
}

// Subnet24 extracts a /24 (IPv4) or /48 (IPv6) prefix for subnet velocity grouping.
func Subnet24(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return "unknown"
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
	}
	v6 := ip.To16()
	return fmt.Sprintf("%02x%02x:%02x%02x:%02x%02x::/48", v6[0], v6[1], v6[2], v6[3], v6[4], v6[5])
}
