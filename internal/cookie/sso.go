package cookie

import (
	"net/http"
	"time"
)

const DefaultCookieName = "gm_sso_session"

// BuildSessionCookie creates a hardened cross-subdomain session cookie.
func BuildSessionCookie(name, token, parentDomain string, ttl time.Duration, secure bool) *http.Cookie {
	if name == "" {
		name = DefaultCookieName
	}
	return &http.Cookie{
		Name:     name,
		Value:    token,
		Path:     "/",
		Domain:   parentDomain,
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
}

// ExtractSessionToken reads the session JWT from the cookie or Authorization Bearer header.
func ExtractSessionToken(r *http.Request, cookieName string) string {
	if cookieName == "" {
		cookieName = DefaultCookieName
	}
	if c, err := r.Cookie(cookieName); err == nil && c.Value != "" {
		return c.Value
	}
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(auth) > len(prefix) && auth[:len(prefix)] == prefix {
		return auth[len(prefix):]
	}
	return ""
}
