package jwt

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

var testSecret = []byte("geometal-reference-gateway-secret-32b")

func TestSignAndVerifyRoundTrip(t *testing.T) {
	now := time.Unix(1760000000, 0)
	token, err := SignHS256(Claims{
		Sub:   "user-001",
		Email: "architect@example.com",
		Roles: []string{"architect"},
		Iss:   "sso.geometal.example",
		Iat:   now.Unix(),
		Exp:   now.Add(15 * time.Minute).Unix(),
	}, testSecret)
	if err != nil {
		t.Fatalf("SignHS256 unexpected error: %v", err)
	}

	claims, err := VerifyHS256(token, testSecret, "sso.geometal.example", now.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("VerifyHS256 unexpected error: %v", err)
	}
	if claims.Sub != "user-001" || claims.Email != "architect@example.com" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
}

func TestVerifyRejectsExpiredTamperedAndAlgNone(t *testing.T) {
	now := time.Unix(1760000000, 0)
	token, err := SignHS256(Claims{
		Sub: "user-001",
		Iss: "sso.geometal.example",
		Iat: now.Unix(),
		Exp: now.Add(1 * time.Minute).Unix(),
	}, testSecret)
	if err != nil {
		t.Fatalf("SignHS256 error: %v", err)
	}

	// Expired check
	if _, err := VerifyHS256(token, testSecret, "sso.geometal.example", now.Add(2*time.Minute)); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}

	// Tampered signature check
	parts := strings.Split(token, ".")
	tampered := parts[0] + "." + parts[1] + ".tamperedSig"
	if _, err := VerifyHS256(tampered, testSecret, "sso.geometal.example", now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}

	// alg:none downgrade attack check
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	noneToken := noneHeader + "." + parts[1] + "."
	if _, err := VerifyHS256(noneToken, testSecret, "sso.geometal.example", now); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("expected ErrInvalidAlgorithm, got %v", err)
	}
}
