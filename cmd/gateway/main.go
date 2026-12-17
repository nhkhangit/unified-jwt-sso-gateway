package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/nhkhangit/unified-jwt-sso-gateway/internal/cookie"
	"github.com/nhkhangit/unified-jwt-sso-gateway/internal/jwt"
	"github.com/nhkhangit/unified-jwt-sso-gateway/internal/ratelimit"
)

func main() {
	secret := os.Getenv("SSO_JWT_SECRET")
	if len(secret) < 16 {
		secret = "dev-only-change-in-production-32b"
	}
	issuer := "sso.geometal.example"
	limiter := ratelimit.NewTokenBucket(30, 5.0)

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("/api/v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		if !limiter.Allow(r.RemoteAddr, time.Now()) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
			return
		}
		token := cookie.ExtractSessionToken(r, cookie.DefaultCookieName)
		if token == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing session token"})
			return
		}
		claims, err := jwt.VerifyHS256(token, []byte(secret), issuer, time.Now())
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, claims)
	})

	addr := ":8085"
	log.Printf("unified-jwt-sso-gateway listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
