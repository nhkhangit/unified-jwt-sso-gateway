package cookie

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestBuildAndExtractSessionCookie(t *testing.T) {
	c := BuildSessionCookie("", "jwt.token.val", ".geometal.example", 15*time.Minute, true)
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie security flags not hardened: %+v", c)
	}
	if c.Domain != ".geometal.example" || c.Path != "/" {
		t.Fatalf("unexpected cookie scope: domain=%s path=%s", c.Domain, c.Path)
	}

	req := httptest.NewRequest(http.MethodGet, "https://docs.geometal.example/api", nil)
	req.AddCookie(c)
	if got := ExtractSessionToken(req, ""); got != "jwt.token.val" {
		t.Fatalf("expected jwt.token.val, got %q", got)
	}

	bearerReq := httptest.NewRequest(http.MethodGet, "https://api.geometal.example/api", nil)
	bearerReq.Header.Set("Authorization", "Bearer cli.jwt.val")
	if got := ExtractSessionToken(bearerReq, ""); got != "cli.jwt.val" {
		t.Fatalf("expected cli.jwt.val, got %q", got)
	}
}
