# Unified JWT SSO Gateway (Zero-Dependency Go)

[![Go Gateway CI](https://github.com/nhkhangit/unified-jwt-sso-gateway/actions/workflows/go-ci.yml/badge.svg)](https://github.com/nhkhangit/unified-jwt-sso-gateway/actions/workflows/go-ci.yml)
[![Geometal Portal](https://img.shields.io/badge/Architecture-geometal.store-0284c7?style=flat-square)](https://geometal.store)

A zero-dependency **Go 1.22** reference gateway implementing **Cross-Subdomain Unified JWT SSO** (`HttpOnly; Secure; SameSite=Lax` cookies), constant-time HS256 verification, and in-memory token-bucket rate limiting — designed by **Khang Nguyen** (*Solution Architect, Geometal*).

---

## Multi-Subdomain Auth & Edge Rate-Limiting Flow

```mermaid
sequenceDiagram
    participant U as Browser
    participant GW as Go SSO Gateway (Edge)
    participant S1 as sa.geometal.store
    participant S2 as arch.geometal.store

    U->>GW: Request with .geometal.example HttpOnly Cookie
    GW->>GW: TokenBucket.Allow(clientIP)
    GW->>GW: VerifyHS256(alg=="HS256", hmac.Equal, exp, iss)
    GW-->>S1: Forward Authenticated Identity Claims
    GW-->>S2: Same Cookie Valid Across Subdomains
```

How does this gateway fit into a site with independent frontends? Follow a reader from the learning hub to the diagram viewer in the [Geometal multi-subdomain SSO blueprint (Vietnamese)](https://arch.geometal.store/blueprints/geometal-unified-sso-subdomain-edge).

## Security Controls Implemented

| Control | Implementation | Mitigated Risk |
| :--- | :--- | :--- |
| Strict Algorithm Check | Rejects any header where `alg != "HS256"` | Prevents `alg: none` & key-confusion attacks |
| Constant-Time Signature Check | Uses `crypto/hmac.Equal` | Prevents timing side-channel leaks |
| Hardened Cookie Scope | `HttpOnly`, `Secure`, `SameSite=Lax`, parent domain | Mitigates XSS token theft & CSRF |
| Edge Token Bucket | Mutex-guarded `Allow(key, now)` | Protects downstream services from burst abuse |

## Verification

```bash
go vet ./...
go test -race -v ./...
go build ./...
```
