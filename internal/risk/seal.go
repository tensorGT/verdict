package risk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"time"
)

// SealedPayload is encrypted with AES-256-GCM so backends can verify locally without a network hop.
type SealedPayload struct {
	RequestID  string  `json:"request_id"`
	VisitorID  string  `json:"visitor_id"`
	Confidence float64 `json:"confidence"`
	MatchType  string  `json:"match_type"`
	IssuedAt   int64   `json:"issued_at"`
	ExpiresAt  int64   `json:"expires_at"`
}

// SealResult encrypts a SealedPayload using AES-256-GCM and returns a base64url token.
func SealResult(secret string, payload SealedPayload) (string, error) {
	key := sha256.Sum256([]byte(secret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nonce, nonce, raw, nil)
	return base64.RawURLEncoding.EncodeToString(ciphertext), nil
}

// UnsealResult decrypts and validates expiration of a sealed_result token.
func UnsealResult(secret, token string) (*SealedPayload, error) {
	data, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, err
	}
	key := sha256.Sum256([]byte(secret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(data) < gcm.NonceSize() {
		return nil, errors.New("invalid sealed token")
	}

	nonce, ct := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, err
	}

	var p SealedPayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, err
	}
	if p.ExpiresAt > 0 && time.Now().UTC().Unix() > p.ExpiresAt {
		return nil, errors.New("sealed token expired")
	}
	return &p, nil
}
