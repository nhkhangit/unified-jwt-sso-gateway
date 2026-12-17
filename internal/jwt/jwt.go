package jwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrInvalidToken     = errors.New("invalid JWT format")
	ErrInvalidAlgorithm = errors.New("unsupported or mismatched JWT algorithm")
	ErrInvalidSignature = errors.New("invalid JWT signature")
	ErrTokenExpired     = errors.New("JWT token expired")
	ErrInvalidIssuer    = errors.New("invalid JWT issuer")
)

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// Claims represents standard identity claims shared across subdomains.
type Claims struct {
	Sub   string   `json:"sub"`
	Email string   `json:"email"`
	Roles []string `json:"roles,omitempty"`
	Iss   string   `json:"iss"`
	Iat   int64    `json:"iat"`
	Exp   int64    `json:"exp"`
}

// SignHS256 signs claims into a compact HS256 JWT string.
func SignHS256(claims Claims, secret []byte) (string, error) {
	if len(secret) < 16 {
		return "", errors.New("signing secret must be at least 16 bytes")
	}
	hdrBytes, err := json.Marshal(header{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := computeHMAC(signingInput, secret)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyHS256 validates header alg, HMAC signature in constant time, issuer, and expiry.
func VerifyHS256(token string, secret []byte, expectedIssuer string, now time.Time) (Claims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return Claims{}, ErrInvalidToken
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: header decode", ErrInvalidToken)
	}
	var hdr header
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return Claims{}, fmt.Errorf("%w: header json", ErrInvalidToken)
	}
	// Strictly enforce HS256 to block alg:none and algorithm-confusion attacks.
	if hdr.Alg != "HS256" {
		return Claims{}, ErrInvalidAlgorithm
	}

	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, ErrInvalidSignature
	}
	signingInput := parts[0] + "." + parts[1]
	expectedSig := computeHMAC(signingInput, secret)
	if !hmac.Equal(gotSig, expectedSig) {
		return Claims{}, ErrInvalidSignature
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: payload decode", ErrInvalidToken)
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return Claims{}, fmt.Errorf("%w: payload json", ErrInvalidToken)
	}

	if expectedIssuer != "" && claims.Iss != expectedIssuer {
		return Claims{}, ErrInvalidIssuer
	}
	if claims.Exp <= now.Unix() {
		return Claims{}, ErrTokenExpired
	}
	return claims, nil
}

func computeHMAC(data string, secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}
