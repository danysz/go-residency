# go-residency

**Zero-PII Multi-Region Data Residency Discovery Server & Regional Cell SDK for Go**

[![Go Reference](https://pkg.go.dev/badge/github.com/danysz/go-residency.svg)](https://pkg.go.dev/github.com/danysz/go-residency)
[![CI](https://github.com/danysz/go-residency/actions/workflows/ci.yml/badge.svg)](https://github.com/danysz/go-residency/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/go-1.24+-00ADD8.svg)](go.mod)

`go-residency` provides a lightweight global discovery control plane and regional cell SDK for applications with strict data residency requirements (GDPR, local data-localization laws, or regional tenant isolation). Built entirely on the Go standard library with zero external dependencies (`go 1.24`), it decouples global routing from regional data storage without ever touching personally identifiable information (PII).

---

## Why Zero-PII?

Multi-region architectures often fall into a compliance trap: to route a user or custom domain to the right regional cluster (`il`, `eu`, `us`), a global routing database ends up storing emails, names, phone numbers, or customer records.

`go-residency` enforces strict **Zero-PII** isolation in the global discovery plane:

- **Opaque Identifiers Only**: The global store persists only opaque user identifiers (`uid` / `sub`), normalized region IDs (e.g., `il`, `eu`, `us`), normalized domain hosts, and opaque short link codes.
- **Minimal JWT Claim Extraction**: `auth.JWKSVerifier` decodes only `sub`, `uid`, `user_id`, `iss`, `aud`, `exp`, and `nbf` — email, name, and phone claims are never parsed, stored, or forwarded.
- **PII-Free Operational Logging**: `server.Server` logs operational errors only, never bearer tokens, payloads, or user attributes.
- **Regional Data Sovereignty**: All customer profiles, documents, and transactional records live exclusively inside each regional cell.

---

## Architecture

```mermaid
flowchart LR
    Client["Client / Browser"] -->|"GET /v1/regions<br/>GET /v1/resolve/user (Bearer JWT)<br/>GET /v1/resolve/domain?host=...<br/>GET /v1/resolve/link/{code}"| Discovery["Global Discovery Plane<br/>server.Server"]

    Discovery <-->|"Verify JWT via JWKS"| IdP["Firebase Auth / OIDC JWKS<br/>auth.JWKSVerifier"]
    Discovery <-->|"Read / Write Opaque Bindings"| Store["Backing Store<br/>Firestore / Postgres / Memory"]

    CellIL["Regional Cell: il<br/>middleware + client SDK"] -->|"HMAC-SHA256 Signed<br/>PUT /v1/bindings/..."| Discovery
    CellEU["Regional Cell: eu<br/>middleware + client SDK"] -->|"HMAC-SHA256 Signed<br/>PUT /v1/bindings/..."| Discovery
    CellUS["Regional Cell: us<br/>middleware + client SDK"] -->|"HMAC-SHA256 Signed<br/>PUT /v1/bindings/..."| Discovery

    Client -->|"X-Expected-Region: il<br/>Response: X-Data-Region: il"| CellIL
    Client -->|"X-Expected-Region: eu<br/>Response: X-Data-Region: eu"| CellEU
    Client -->|"X-Expected-Region: us<br/>Response: X-Data-Region: us"| CellUS
```

---

## Features & Package Layout

| Package / Path | Purpose | Key Exports |
| --- | --- | --- |
| `github.com/danysz/go-residency` (`residency.go`) | Core domain types, region/host normalization & validation, immutable region registry | `Region`, `UserBinding`, `DomainBinding`, `LinkRedirect`, `Registry`, `NewRegistry`, `NormalizeRegionID`, `ValidRegionID`, `NormalizeHost` |
| `github.com/danysz/go-residency` (`tokens.go`) | Region-prefixed opaque token & link code helpers with legacy fallback | `RegionSeparator`, `EncodeCode`, `DecodeCode`, `DecodeCodeWithRegistry` |
| `github.com/danysz/go-residency/hmacauth` | HMAC-SHA256 request signing, verification, and replay-window middleware | `Signer`, `NewSigner`, `Sign`, `SignRequest`, `Verify`, `VerifyRequest`, `Middleware`, `HeaderTimestamp`, `HeaderSignature` |
| `github.com/danysz/go-residency/auth` | Zero-PII Bearer token verification for Firebase Auth & OIDC JWKS | `TokenVerifier`, `TokenVerifierFunc`, `StaticVerifier`, `NewStaticVerifier`, `JWKSVerifier`, `JWKSConfig`, `NewJWKSVerifier`, `NewFirebaseVerifier` |
| `github.com/danysz/go-residency/store` | Persistence interface and concurrency-safe backends | `Store`, `MemoryStore`, `NewMemoryStore`, `FirestoreStore`, `FirestoreConfig`, `NewFirestoreStore`, `PostgresStore`, `NewPostgresStore` |
| `github.com/danysz/go-residency/server` | Global discovery plane HTTP server (`http.Handler`) | `Server`, `Config`, `New` |
| `github.com/danysz/go-residency/client` | Resilient regional cell SDK with HMAC signing and exponential backoff retries | `Client`, `Config`, `New`, `APIError`, `ErrMissingHMACSecret` |
| `github.com/danysz/go-residency/middleware` | Cell boundary middleware advertising `X-Data-Region` and guarding `X-Expected-Region` | `New`, `WithOnMismatch`, `WithSkipPaths`, `HeaderDataRegion`, `HeaderExpectedRegion` |
| `cmd/residency-server` | Standalone discovery server binary & Docker entrypoint | CLI / container server |

---

## Quickstart

**Deployment Modes:**
- **Standalone discovery server**: Deploy `cmd/residency-server` directly (or via the included `Dockerfile`) as a dedicated global routing microservice.
- **Embedded discovery server**: Mount `server.New` as an `http.Handler` inside an existing Go API gateway or edge service.
- **Regional cell SDK**: Import `client`, `middleware`, and root `tokens` helpers (`EncodeCode`/`DecodeCode`) in each regional service to publish opaque bindings and enforce region boundaries.

### Installation

```bash
go get github.com/danysz/go-residency
```

### Embedding the Discovery Server

```go
package main

import (
	"log"
	"net/http"
	"os"

	"github.com/danysz/go-residency"
	"github.com/danysz/go-residency/auth"
	"github.com/danysz/go-residency/hmacauth"
	"github.com/danysz/go-residency/server"
	"github.com/danysz/go-residency/store"
)

func main() {
	reg, err := residency.NewRegistry([]residency.Region{
		{
			ID:         "il",
			Name:       "Israel",
			APIURL:     "https://il-api.example.com",
			BookingURL: "https://il.example.com",
			Active:     true,
		},
		{
			ID:         "eu",
			Name:       "European Union",
			APIURL:     "https://eu-api.example.com",
			BookingURL: "https://eu.example.com",
			Active:     true,
		},
		{
			ID:         "us",
			Name:       "United States",
			APIURL:     "https://us-api.example.com",
			BookingURL: "https://us.example.com",
			Active:     true,
			Default:    true,
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	st := store.NewMemoryStore()

	verifier, err := auth.NewFirebaseVerifier(os.Getenv("FIREBASE_PROJECT_ID"))
	if err != nil {
		log.Fatal(err)
	}

	signer, err := hmacauth.NewSigner([]byte(os.Getenv("RESIDENCY_HMAC_SECRET")))
	if err != nil {
		log.Fatal(err)
	}

	srv, err := server.New(server.Config{
		Registry: reg,
		Store:    st,
		Verifier: verifier,
		HMAC:     signer,
	})
	if err != nil {
		log.Fatal(err)
	}

	log.Fatal(http.ListenAndServe(":8080", srv))
}
```

### Regional Cell SDK

#### Client (`client.New`)

Regional cells use `client.Client` to register opaque user, domain, and link bindings with automatic HMAC-SHA256 signing and exponential backoff retries on `429` / `5xx` / transient network errors:

```go
c, err := client.New(client.Config{
	BaseURL:    "https://discovery.example.com",
	HMACSecret: []byte(os.Getenv("RESIDENCY_HMAC_SECRET")),
})
if err != nil {
	log.Fatal(err)
}

// Bind an opaque user ID to region "il" and mark it as primary.
userBinding, err := c.BindUser(ctx, "usr_9f8a7b", "il", true)

// Bind a custom tenant domain to region "il".
domainBinding, err := c.BindDomain(ctx, "acme.example.com", "il")

// Register an explicit short-link redirect to region "il".
linkRedirect, err := c.BindLinkRedirect(ctx, "promo-2026", "il")

// Fetch active regions from the discovery plane (does not require HMACSecret).
regions, err := c.ListRegions(ctx)
```

#### Middleware (`middleware.New`)

Each regional cell wraps its HTTP routes with `middleware.New` to advertise its serving region via `X-Data-Region` and reject cross-region requests that carry a mismatched `X-Expected-Region` header:

```go
cellMW := middleware.New("il",
	middleware.WithSkipPaths("/healthz"),
)

mux := http.NewServeMux()
mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
})
mux.HandleFunc("GET /v1/records", recordsHandler)

log.Fatal(http.ListenAndServe(":8081", cellMW(mux)))
```

#### Region-Prefixed Tokens (`residency.EncodeCode` / `DecodeCode`)

Embed region affinity directly into opaque booking or invite codes while staying backward-compatible with legacy unprefixed codes:

```go
// Encode with region prefix: "il_abc123"
prefixed, err := residency.EncodeCode("il", "abc123")

// Decode with a fallback default region for legacy unprefixed codes
region, code, isPrefixed := residency.DecodeCode(prefixed, "us")
// region == "il", code == "abc123", isPrefixed == true

// Decode against a *residency.Registry (validates prefix exists in registry)
region, code, isPrefixed = residency.DecodeCodeWithRegistry("legacy123", reg)
// region == "us" (registry default), code == "legacy123", isPrefixed == false
```

### Running Standalone / Docker

Build and run the standalone discovery server container:

```bash
docker build -t residency-server .

docker run --rm -p 8080:8080 \
  -e PORT=8080 \
  -e STORE_BACKEND=memory \
  -e HMAC_SECRET="replace-with-32-byte-secret" \
  -e REGIONS_JSON='[{"id":"il","name":"Israel","apiUrl":"https://il-api.example.com","bookingUrl":"https://il.example.com","active":true},{"id":"us","name":"United States","apiUrl":"https://us-api.example.com","bookingUrl":"https://us.example.com","active":true,"default":true}]' \
  residency-server
```

| Environment Variable | Purpose | Default / Notes |
| --- | --- | --- |
| `PORT` | HTTP listen port (`1`–`65535`) | `8080` |
| `REGIONS_JSON` | JSON array of `residency.Region` objects | Required (unless `REGIONS_FILE` is set) |
| `REGIONS_FILE` | Path to JSON file containing `residency.Region` array | Alternative to `REGIONS_JSON` |
| `STORE_BACKEND` | Backing store (`memory` or `firestore`) | `memory` |
| `HMAC_SECRET` | Shared secret for HMAC-SHA256 write endpoints (`PUT /v1/bindings/...`) | Optional; if unset, binding writes return `503` |
| `FIREBASE_PROJECT_ID` | Firebase project ID for `auth.NewFirebaseVerifier` (mutually exclusive with `JWKS_URL`) | Optional; if neither is set, `/v1/resolve/user` returns `503` |
| `JWKS_URL` | Custom OIDC JWKS endpoint URL for `auth.NewJWKSVerifier` (mutually exclusive with `FIREBASE_PROJECT_ID`) | Optional |
| `JWT_ISSUER` / `JWT_AUDIENCE` | Expected `iss` and `aud` claims when using `JWKS_URL` | Optional |
| `FIRESTORE_PROJECT_ID` | GCP project ID when `STORE_BACKEND=firestore` | Required for `firestore` |
| `FIRESTORE_DATABASE_ID` | Firestore database ID | `(default)` |
| `FIRESTORE_COLLECTION_PREFIX` | Optional prefix prepended to Firestore collection names | Optional |
| `FIRESTORE_EMULATOR_HOST` | Firestore emulator host (`host:port`), checked automatically by `store.NewFirestoreStore` | Optional (local dev) |
| `REGIONS_CACHE_TTL` | `Cache-Control` max-age duration for `GET /v1/regions` (e.g., `5m`) | `5m` |

---

## HTTP API Reference

| Method & Path | Auth | Request / Query | Response / Behavior |
| --- | --- | --- | --- |
| `GET /healthz` | Public | — | `200 OK` `{"status":"ok"}` |
| `GET /v1/regions` | Public | — | `200 OK` `{"regions":[...]}` active regions with `Cache-Control: public, max-age=<ttl>` |
| `GET /v1/resolve/user` | `Authorization: Bearer <jwt>` | Verified via `auth.TokenVerifier` | `200 OK` `{"uid":"...","regions":[...],"primary":"..."}` (empty `regions` if unbound; `503` if verifier nil) |
| `GET /v1/resolve/domain` | Public | `?host=<hostname>` (normalized) | `200 OK` `{"host":"...","region":"...","apiUrl":"...","bookingUrl":"..."}` (`404` if not found) |
| `GET /v1/resolve/link/{code}` | Public | Path `{code}` | `302 Found` redirect to `<bookingUrl>/s/<code>` with `Cache-Control: no-store` (uses explicit store override or `DecodeCodeWithRegistry`) |
| `PUT /v1/bindings/user/{uid}` | HMAC-SHA256 | `{"region":"il","action":"add"\|"remove","primary":true}` | `200 OK` `residency.UserBinding` (`action` defaults to `"add"`) |
| `PUT /v1/bindings/domain/{host}` | HMAC-SHA256 | `{"region":"il","action":"add"\|"remove"}` | `200 OK` `residency.DomainBinding` on `"add"`; `204 No Content` on `"remove"` |
| `PUT /v1/bindings/link-redirect/{code}` | HMAC-SHA256 | `{"targetRegion":"il","action":"add"\|"remove"}` | `200 OK` `residency.LinkRedirect` on `"add"`; `204 No Content` on `"remove"` |

---

## Security Model

### 1. HMAC-SHA256 Request Signing (`hmacauth`)

Write endpoints (`PUT /v1/bindings/...`) require two headers:

- `X-Residency-Timestamp`: Base-10 Unix timestamp in seconds.
- `X-Residency-Signature`: Lowercase hex-encoded HMAC-SHA256 over the canonical string:

```text
<timestamp>\n<UPPERCASE_METHOD>\n<url_path>\n<lowercase_hex_sha256_of_body>
```

- **Replay Window**: Requests outside `±5m` (`hmacauth.DefaultReplayWindow`) are rejected with `401 Unauthorized`.
- **Constant-Time Verification**: Signatures are compared with `crypto/hmac.Equal`.
- **Bounded Bodies**: Request bodies are capped at `1 MiB` (`hmacauth.DefaultMaxBodyBytes`), returning `413 Request Entity Too Large` if exceeded.

### 2. JWKS Caching & Key Rotation (`auth`)

- **Algorithm Enforcement**: Supports `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, and `ES512`; explicitly rejects `alg: "none"`.
- **Cache-Control Aware**: Caches public keys using the endpoint's `Cache-Control: max-age` directive (clamped between `10s` and `24h`, defaulting to `1h`).
- **Key Rotation**: When a token presents an unseen `kid`, `JWKSVerifier` refreshes the JWKS document (coalesced across goroutines and rate-limited by `MinRefreshInterval`, default `10s`).
- **Claim Validation**: Enforces `exp`, optional `nbf` (with `30s` default clock skew), `iss`, and `aud`, and requires a non-empty `sub`, `uid`, or `user_id`.

### 3. Regional Conflict Guard (`middleware`)

- Every response served through `middleware.New(region)` includes `X-Data-Region: <region>`.
- If an incoming request includes `X-Expected-Region` and its normalized value differs from the serving cell's region (and the path is not in `WithSkipPaths`), the middleware aborts with `409 Conflict`:

```json
{"error":"region_mismatch","expected":"eu","actual":"il"}
```

---

## License

[MIT](LICENSE) © 2026 danysz
