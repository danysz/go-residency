package auth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FirebaseJWKSURL is the Google service account JWKS endpoint for verifying
// Firebase Auth ID tokens.
const FirebaseJWKSURL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"

const (
	defaultHTTPTimeout        = 10 * time.Second
	defaultCacheTTL           = 1 * time.Hour
	defaultClockSkew          = 30 * time.Second
	defaultMinRefreshInterval = 10 * time.Second
	minCacheTTL               = 10 * time.Second
	maxCacheTTL               = 24 * time.Hour
	maxJWKSBodyBytes          = 1 << 20 // 1 MiB
)

// JWKSConfig configures a JWKSVerifier.
type JWKSConfig struct {
	// JWKSURL is the HTTP/HTTPS endpoint serving the JSON Web Key Set (required).
	JWKSURL string

	// Issuer, if non-empty, requires an exact match on the token's iss claim.
	Issuer string

	// Audience, if non-empty, requires the token's aud claim (string or string array)
	// to contain this value.
	Audience string

	// HTTPClient is used to fetch the JWKS document. Defaults to a client with a 10s timeout.
	HTTPClient *http.Client

	// CacheTTL is the fallback cache lifetime when the JWKS response lacks a
	// Cache-Control max-age directive. Defaults to 1 hour.
	CacheTTL time.Duration

	// ClockSkew is the allowed clock skew when evaluating exp and nbf claims.
	// Defaults to 30 seconds.
	ClockSkew time.Duration

	// MinRefreshInterval limits how frequently an unknown kid can trigger a JWKS
	// refresh. Defaults to 10 seconds.
	MinRefreshInterval time.Duration

	// Now returns the current time. Defaults to time.Now.
	Now func() time.Time
}

type jwksCache struct {
	keys        map[string]crypto.PublicKey
	allKeys     []crypto.PublicKey
	expiresAt   time.Time
	lastRefresh time.Time
	hasLoaded   bool
}

// JWKSVerifier verifies compact JWS/JWT tokens against a remote JWKS endpoint
// with thread-safe caching and zero-PII claim extraction.
type JWKSVerifier struct {
	jwksURL            string
	issuer             string
	audience           string
	httpClient         *http.Client
	cacheTTL           time.Duration
	clockSkew          time.Duration
	minRefreshInterval time.Duration
	now                func() time.Time

	refreshMu sync.Mutex
	mu        sync.RWMutex
	cache     jwksCache
}

// NewJWKSVerifier creates a JWKSVerifier from cfg.
func NewJWKSVerifier(cfg JWKSConfig) (*JWKSVerifier, error) {
	jwksURL := strings.TrimSpace(cfg.JWKSURL)
	if jwksURL == "" {
		return nil, errors.New("auth: JWKSURL must not be empty")
	}
	parsedURL, err := url.Parse(jwksURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return nil, errors.New("auth: JWKSURL must be a valid http or https URL")
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultCacheTTL
	}
	clockSkew := cfg.ClockSkew
	if clockSkew <= 0 {
		clockSkew = defaultClockSkew
	}
	minRefresh := cfg.MinRefreshInterval
	if minRefresh <= 0 {
		minRefresh = defaultMinRefreshInterval
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &JWKSVerifier{
		jwksURL:            jwksURL,
		issuer:             cfg.Issuer,
		audience:           cfg.Audience,
		httpClient:         httpClient,
		cacheTTL:           cacheTTL,
		clockSkew:          clockSkew,
		minRefreshInterval: minRefresh,
		now:                nowFn,
	}, nil
}

// NewFirebaseVerifier creates a JWKSVerifier preconfigured for Firebase Auth
// ID tokens issued for projectID. Optional config mutators can override defaults
// such as HTTPClient or JWKSURL for testing.
func NewFirebaseVerifier(projectID string, opts ...func(*JWKSConfig)) (*JWKSVerifier, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, errors.New("auth: firebase projectID must not be empty")
	}
	cfg := JWKSConfig{
		JWKSURL:  FirebaseJWKSURL,
		Issuer:   "https://securetoken.google.com/" + projectID,
		Audience: projectID,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return NewJWKSVerifier(cfg)
}

type jwsHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type audience []string

func (a *audience) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*a = nil
		return nil
	}
	var single string
	if err := json.Unmarshal(trimmed, &single); err == nil {
		*a = []string{single}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(trimmed, &multi); err == nil {
		*a = multi
		return nil
	}
	return errors.New("auth: invalid aud claim")
}

// tokenClaims decodes only standard and zero-PII subject claims.
type tokenClaims struct {
	Sub    string   `json:"sub"`
	UID    string   `json:"uid"`
	UserID string   `json:"user_id"`
	Iss    string   `json:"iss"`
	Aud    audience `json:"aud"`
	Exp    *float64 `json:"exp"`
	Nbf    *float64 `json:"nbf"`
}

type algSpec struct {
	hash    crypto.Hash
	isECDSA bool
	curve   elliptic.Curve
}

var supportedAlgs = map[string]algSpec{
	"RS256": {hash: crypto.SHA256},
	"RS384": {hash: crypto.SHA384},
	"RS512": {hash: crypto.SHA512},
	"ES256": {hash: crypto.SHA256, isECDSA: true, curve: elliptic.P256()},
	"ES384": {hash: crypto.SHA384, isECDSA: true, curve: elliptic.P384()},
	"ES512": {hash: crypto.SHA512, isECDSA: true, curve: elliptic.P521()},
}

// VerifyToken parses, cryptographically verifies, and validates a compact JWS/JWT,
// returning only the opaque user identifier (sub, uid, or user_id).
func (v *JWKSVerifier) VerifyToken(ctx context.Context, rawToken string) (string, error) {
	if v == nil {
		return "", ErrInvalidToken
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	headerB64, payloadB64, sigB64, signingInput, ok := splitCompactJWS(rawToken)
	if !ok {
		return "", ErrInvalidToken
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(headerB64)
	if err != nil {
		return "", ErrInvalidToken
	}
	var hdr jwsHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return "", ErrInvalidToken
	}

	spec, supported := supportedAlgs[hdr.Alg]
	if !supported || hdr.Alg == "none" {
		return "", ErrUnsupportedAlgorithm
	}

	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sig) == 0 {
		return "", ErrInvalidToken
	}

	pubKey, err := v.lookupKey(ctx, hdr.Kid)
	if err != nil {
		return "", err
	}

	if err := verifySignature(spec, pubKey, signingInput, sig); err != nil {
		return "", err
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return "", ErrInvalidToken
	}
	var claims tokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return "", ErrInvalidToken
	}

	now := v.now()
	if err := v.validateClaims(&claims, now); err != nil {
		return "", err
	}

	uid := claims.Sub
	if uid == "" {
		uid = claims.UID
	}
	if uid == "" {
		uid = claims.UserID
	}
	if uid == "" {
		return "", ErrMissingSubject
	}
	return uid, nil
}

func splitCompactJWS(raw string) (headerB64, payloadB64, sigB64, signingInput string, ok bool) {
	firstDot := strings.IndexByte(raw, '.')
	if firstDot <= 0 {
		return "", "", "", "", false
	}
	rest := raw[firstDot+1:]
	secondDotRel := strings.IndexByte(rest, '.')
	if secondDotRel <= 0 {
		return "", "", "", "", false
	}
	secondDot := firstDot + 1 + secondDotRel
	sigB64 = raw[secondDot+1:]
	if strings.IndexByte(sigB64, '.') >= 0 {
		return "", "", "", "", false
	}
	return raw[:firstDot], raw[firstDot+1 : secondDot], sigB64, raw[:secondDot], true
}

func verifySignature(spec algSpec, pub crypto.PublicKey, signingInput string, sig []byte) error {
	digest := hashMessage(spec.hash, []byte(signingInput))

	if !spec.isECDSA {
		rsaKey, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: expected RSA public key", ErrInvalidToken)
		}
		if err := rsa.VerifyPKCS1v15(rsaKey, spec.hash, digest, sig); err != nil {
			return ErrInvalidToken
		}
		return nil
	}

	ecKey, ok := pub.(*ecdsa.PublicKey)
	if !ok || ecKey.Curve != spec.curve {
		return fmt.Errorf("%w: expected ECDSA public key for curve %s", ErrInvalidToken, spec.curve.Params().Name)
	}
	coordSize := (spec.curve.Params().BitSize + 7) / 8
	if len(sig) != 2*coordSize {
		return ErrInvalidToken
	}
	r := new(big.Int).SetBytes(sig[:coordSize])
	s := new(big.Int).SetBytes(sig[coordSize:])
	if !ecdsa.Verify(ecKey, digest, r, s) {
		return ErrInvalidToken
	}
	return nil
}

func hashMessage(h crypto.Hash, data []byte) []byte {
	switch h {
	case crypto.SHA256:
		sum := sha256.Sum256(data)
		return sum[:]
	case crypto.SHA384:
		sum := sha512.Sum384(data)
		return sum[:]
	case crypto.SHA512:
		sum := sha512.Sum512(data)
		return sum[:]
	default:
		return nil
	}
}

func (v *JWKSVerifier) validateClaims(claims *tokenClaims, now time.Time) error {
	nowSec := float64(now.Unix()) + float64(now.Nanosecond())/1e9
	skewSec := v.clockSkew.Seconds()

	if claims.Exp == nil {
		return fmt.Errorf("%w: missing exp claim", ErrInvalidToken)
	}
	if math.IsNaN(*claims.Exp) || !(nowSec-skewSec < *claims.Exp) {
		return ErrTokenExpired
	}

	if claims.Nbf != nil {
		if math.IsNaN(*claims.Nbf) || !(nowSec+skewSec >= *claims.Nbf) {
			return ErrTokenNotYetValid
		}
	}

	if v.issuer != "" && claims.Iss != v.issuer {
		return ErrInvalidIssuer
	}

	if v.audience != "" && !slices.Contains(claims.Aud, v.audience) {
		return ErrInvalidAudience
	}

	return nil
}

func (c *jwksCache) findKey(kid string) (crypto.PublicKey, bool) {
	if kid != "" {
		k, ok := c.keys[kid]
		return k, ok
	}
	if len(c.allKeys) == 1 {
		return c.allKeys[0], true
	}
	return nil, false
}

func (v *JWKSVerifier) lookupKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	v.mu.RLock()
	now := v.now()
	if v.cache.hasLoaded && now.Before(v.cache.expiresAt) {
		if key, ok := v.cache.findKey(kid); ok {
			v.mu.RUnlock()
			return key, nil
		}
		if now.Sub(v.cache.lastRefresh) < v.minRefreshInterval {
			v.mu.RUnlock()
			return nil, ErrKeyNotFound
		}
	}
	v.mu.RUnlock()

	return v.refreshAndLookup(ctx, kid)
}

func (v *JWKSVerifier) refreshAndLookup(ctx context.Context, kid string) (crypto.PublicKey, error) {
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	v.mu.RLock()
	now := v.now()
	if v.cache.hasLoaded && now.Before(v.cache.expiresAt) {
		if key, ok := v.cache.findKey(kid); ok {
			v.mu.RUnlock()
			return key, nil
		}
		if now.Sub(v.cache.lastRefresh) < v.minRefreshInterval {
			v.mu.RUnlock()
			return nil, ErrKeyNotFound
		}
	}
	v.mu.RUnlock()

	keys, allKeys, ttl, err := v.fetchJWKS(ctx)
	if err != nil {
		return nil, err
	}

	fetchNow := v.now()
	v.mu.Lock()
	v.cache = jwksCache{
		keys:        keys,
		allKeys:     allKeys,
		expiresAt:   fetchNow.Add(ttl),
		lastRefresh: fetchNow,
		hasLoaded:   true,
	}
	key, ok := v.cache.findKey(kid)
	v.mu.Unlock()

	if !ok {
		return nil, ErrKeyNotFound
	}
	return key, nil
}

func (v *JWKSVerifier) fetchJWKS(ctx context.Context) (map[string]crypto.PublicKey, []crypto.PublicKey, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("auth: build jwks request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("auth: fetch jwks: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, nil, 0, fmt.Errorf("auth: jwks endpoint returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBodyBytes+1))
	if err != nil {
		return nil, nil, 0, fmt.Errorf("auth: read jwks response: %w", err)
	}
	if len(body) > maxJWKSBodyBytes {
		return nil, nil, 0, errors.New("auth: jwks response exceeds maximum size")
	}

	keys, allKeys, err := parseJWKS(body)
	if err != nil {
		return nil, nil, 0, err
	}

	ttl := parseCacheControlTTL(resp.Header.Values("Cache-Control"), v.cacheTTL)
	return keys, allKeys, ttl, nil
}

func parseCacheControlTTL(headers []string, fallback time.Duration) time.Duration {
	for _, h := range headers {
		for _, part := range strings.Split(h, ",") {
			directive := strings.TrimSpace(part)
			if len(directive) < len("max-age=") {
				continue
			}
			if !strings.EqualFold(directive[:len("max-age=")], "max-age=") {
				continue
			}
			val := strings.TrimSpace(directive[len("max-age="):])
			val = strings.Trim(val, `"`)
			secs, err := strconv.ParseInt(val, 10, 64)
			if err != nil || secs < 0 {
				continue
			}
			if secs >= int64(maxCacheTTL/time.Second) {
				return maxCacheTTL
			}
			d := time.Duration(secs) * time.Second
			if d < minCacheTTL {
				return minCacheTTL
			}
			return d
		}
	}
	return fallback
}

type jwksDocument struct {
	Keys []json.RawMessage `json:"keys"`
}

type rawJWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func parseJWKS(data []byte) (map[string]crypto.PublicKey, []crypto.PublicKey, error) {
	var doc jwksDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("auth: decode jwks: %w", err)
	}
	if doc.Keys == nil {
		return nil, nil, errors.New("auth: invalid jwks document")
	}

	keys := make(map[string]crypto.PublicKey, len(doc.Keys))
	var allKeys []crypto.PublicKey

	for _, raw := range doc.Keys {
		var jwk rawJWK
		if err := json.Unmarshal(raw, &jwk); err != nil {
			continue
		}
		if jwk.Use != "" && jwk.Use != "sig" {
			continue
		}
		pub, ok := parseSingleJWK(&jwk)
		if !ok {
			continue
		}
		allKeys = append(allKeys, pub)
		if jwk.Kid != "" {
			keys[jwk.Kid] = pub
		}
	}

	return keys, allKeys, nil
}

func parseSingleJWK(jwk *rawJWK) (crypto.PublicKey, bool) {
	switch jwk.Kty {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(jwk.N)
		if err != nil || len(nBytes) == 0 {
			return nil, false
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(jwk.E)
		if err != nil || len(eBytes) == 0 {
			return nil, false
		}
		n := new(big.Int).SetBytes(nBytes)
		eBig := new(big.Int).SetBytes(eBytes)
		if n.Sign() <= 0 || !eBig.IsInt64() {
			return nil, false
		}
		eVal := eBig.Int64()
		if eVal < 2 || eVal > math.MaxInt32 {
			return nil, false
		}
		return &rsa.PublicKey{N: n, E: int(eVal)}, true

	case "EC":
		var curve elliptic.Curve
		switch jwk.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, false
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
		if err != nil || len(xBytes) == 0 {
			return nil, false
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(jwk.Y)
		if err != nil || len(yBytes) == 0 {
			return nil, false
		}
		coordSize := (curve.Params().BitSize + 7) / 8
		if len(xBytes) > coordSize || len(yBytes) > coordSize {
			return nil, false
		}
		pub := &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}
		if _, err := pub.ECDH(); err != nil {
			return nil, false
		}
		return pub, true

	default:
		return nil, false
	}
}
