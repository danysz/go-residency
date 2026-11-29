package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testKeySet struct {
	mu           sync.RWMutex
	keys         []map[string]any
	cacheControl string
	fetchCount   atomic.Int64
}

func (ks *testKeySet) setKeys(keys []map[string]any) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.keys = keys
}

func (ks *testKeySet) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ks.fetchCount.Add(1)
		ks.mu.RLock()
		keys := ks.keys
		cc := ks.cacheControl
		ks.mu.RUnlock()

		if cc != "" {
			w.Header().Set("Cache-Control", cc)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	})
}

func rsaJWK(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"kid": kid,
		"use": "sig",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func ecJWK(kid string, pub *ecdsa.PublicKey) map[string]any {
	coordSize := (pub.Curve.Params().BitSize + 7) / 8
	xBytes := make([]byte, coordSize)
	yBytes := make([]byte, coordSize)
	pub.X.FillBytes(xBytes)
	pub.Y.FillBytes(yBytes)
	return map[string]any{
		"kty": "EC",
		"kid": kid,
		"use": "sig",
		"crv": pub.Curve.Params().Name,
		"x":   base64.RawURLEncoding.EncodeToString(xBytes),
		"y":   base64.RawURLEncoding.EncodeToString(yBytes),
	}
}

func signJWT(t *testing.T, alg, kid string, signer any, claims map[string]any) string {
	t.Helper()

	header := map[string]any{"alg": alg, "typ": "JWT"}
	if kid != "" {
		header["kid"] = kid
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)

	if alg == "none" {
		return signingInput + "."
	}

	var hashAlgo crypto.Hash
	var digest []byte
	switch alg {
	case "RS256", "ES256":
		hashAlgo = crypto.SHA256
		sum := sha256.Sum256([]byte(signingInput))
		digest = sum[:]
	case "RS384", "ES384":
		hashAlgo = crypto.SHA384
		sum := sha512.Sum384([]byte(signingInput))
		digest = sum[:]
	case "RS512", "ES512":
		hashAlgo = crypto.SHA512
		sum := sha512.Sum512([]byte(signingInput))
		digest = sum[:]
	default:
		return signingInput + "." + base64.RawURLEncoding.EncodeToString([]byte("sig"))
	}

	var sig []byte
	switch k := signer.(type) {
	case *rsa.PrivateKey:
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, hashAlgo, digest)
		if err != nil {
			t.Fatalf("rsa sign: %v", err)
		}
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			t.Fatalf("ecdsa sign: %v", err)
		}
		coordSize := (k.Curve.Params().BitSize + 7) / 8
		sig = make([]byte, 2*coordSize)
		r.FillBytes(sig[:coordSize])
		s.FillBytes(sig[coordSize:])
	default:
		t.Fatalf("unsupported signer type %T", signer)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestStaticVerifierAndFunc(t *testing.T) {
	src := map[string]string{
		"tok-1": "user-1",
		"empty": "",
		"":      "ignored",
	}
	v := NewStaticVerifier(src)
	// Mutate caller map to verify defensive copy.
	src["tok-1"] = "mutated"
	src["tok-2"] = "user-2"

	var iface TokenVerifier = v
	uid, err := iface.VerifyToken(context.Background(), "tok-1")
	if err != nil || uid != "user-1" {
		t.Fatalf("VerifyToken(tok-1) = (%q, %v), want (user-1, nil)", uid, err)
	}
	for _, bad := range []string{"", "tok-2", "empty", "unknown"} {
		if _, err := v.VerifyToken(context.Background(), bad); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("VerifyToken(%q) err = %v, want ErrInvalidToken", bad, err)
		}
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.VerifyToken(canceled, "tok-1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx err = %v, want context.Canceled", err)
	}

	fn := TokenVerifierFunc(func(_ context.Context, tok string) (string, error) {
		if tok == "ok" {
			return "u-fn", nil
		}
		return "", ErrInvalidToken
	})
	if uid, err := fn.VerifyToken(context.Background(), "ok"); err != nil || uid != "u-fn" {
		t.Fatalf("TokenVerifierFunc = (%q, %v), want (u-fn, nil)", uid, err)
	}
	var nilFn TokenVerifierFunc
	if _, err := nilFn.VerifyToken(context.Background(), "ok"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("nil TokenVerifierFunc err = %v, want ErrInvalidToken", err)
	}
}

func TestJWKSVerifier_Algorithms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa generate: %v", err)
	}
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("p256 generate: %v", err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("p384 generate: %v", err)
	}
	p521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("p521 generate: %v", err)
	}

	ks := &testKeySet{
		keys: []map[string]any{
			rsaJWK("rsa-1", &rsaKey.PublicKey),
			ecJWK("ec-256", &p256Key.PublicKey),
			ecJWK("ec-384", &p384Key.PublicKey),
			ecJWK("ec-521", &p521Key.PublicKey),
		},
	}
	srv := httptest.NewServer(ks.handler())
	defer srv.Close()

	now := time.Unix(1700000000, 0)
	v, err := NewJWKSVerifier(JWKSConfig{
		JWKSURL:  srv.URL,
		Issuer:   "https://issuer.example",
		Audience: "app-aud",
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSVerifier: %v", err)
	}

	cases := []struct {
		alg    string
		kid    string
		signer any
	}{
		{"RS256", "rsa-1", rsaKey},
		{"RS384", "rsa-1", rsaKey},
		{"RS512", "rsa-1", rsaKey},
		{"ES256", "ec-256", p256Key},
		{"ES384", "ec-384", p384Key},
		{"ES512", "ec-521", p521Key},
	}

	for _, tc := range cases {
		t.Run(tc.alg, func(t *testing.T) {
			tok := signJWT(t, tc.alg, tc.kid, tc.signer, map[string]any{
				"sub": "user-123",
				"iss": "https://issuer.example",
				"aud": "app-aud",
				"exp": now.Add(5 * time.Minute).Unix(),
			})
			uid, err := v.VerifyToken(context.Background(), tok)
			if err != nil {
				t.Fatalf("VerifyToken(%s): %v", tc.alg, err)
			}
			if uid != "user-123" {
				t.Fatalf("uid = %q, want user-123", uid)
			}
		})
	}
}

func TestJWKSVerifier_SecurityAndClaimsValidation(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	p256Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384Key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)

	ks := &testKeySet{
		keys: []map[string]any{
			rsaJWK("rsa-1", &rsaKey.PublicKey),
			ecJWK("ec-256", &p256Key.PublicKey),
			ecJWK("ec-384", &p384Key.PublicKey),
			// Malformed and unsupported keys should be skipped gracefully.
			{"kty": "RSA", "kid": "bad-rsa", "n": "!!!", "e": "AQAB"},
			{"kty": "EC", "kid": "bad-ec", "crv": "P-256", "x": "AAAA", "y": "BBBB"},
			{"kty": "oct", "kid": "sym", "k": "secret"},
			{"kty": "RSA", "kid": "enc-only", "use": "enc", "n": "AQAB", "e": "AQAB"},
		},
	}
	srv := httptest.NewServer(ks.handler())
	defer srv.Close()

	now := time.Unix(1700000000, 0)
	v, err := NewJWKSVerifier(JWKSConfig{
		JWKSURL:   srv.URL,
		Issuer:    "https://issuer.example",
		Audience:  "my-aud",
		ClockSkew: 30 * time.Second,
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSVerifier: %v", err)
	}

	validClaims := func() map[string]any {
		return map[string]any{
			"sub": "sub-1",
			"iss": "https://issuer.example",
			"aud": "my-aud",
			"exp": now.Add(time.Minute).Unix(),
		}
	}

	t.Run("alg none rejected", func(t *testing.T) {
		tok := signJWT(t, "none", "rsa-1", nil, validClaims())
		if _, err := v.VerifyToken(context.Background(), tok); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("err = %v, want ErrUnsupportedAlgorithm", err)
		}
		tokWithSig := tok + "ZmFrZXNpZw"
		if _, err := v.VerifyToken(context.Background(), tokWithSig); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("none with sig err = %v, want ErrUnsupportedAlgorithm", err)
		}
	})

	t.Run("unsupported alg HS256 rejected", func(t *testing.T) {
		tok := signJWT(t, "HS256", "rsa-1", nil, validClaims())
		if _, err := v.VerifyToken(context.Background(), tok); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("err = %v, want ErrUnsupportedAlgorithm", err)
		}
	})

	t.Run("malformed compact JWS", func(t *testing.T) {
		emptySigRS256 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"rsa-1"}`)) + "." +
			base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u1","exp":1700000060}`)) + "."
		for _, raw := range []string{"", "a.b", "a.b.c.d", "a..c", ".b.c", "a.b.", emptySigRS256} {
			if _, err := v.VerifyToken(context.Background(), raw); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("raw=%q err = %v, want ErrInvalidToken", raw, err)
			}
		}
	})

	t.Run("tampered signature and payload", func(t *testing.T) {
		tok := signJWT(t, "RS256", "rsa-1", rsaKey, validClaims())
		tamperedSig := tok[:len(tok)-4] + "AAAA"
		if _, err := v.VerifyToken(context.Background(), tamperedSig); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("tampered sig err = %v, want ErrInvalidToken", err)
		}

		// Replace payload segment while keeping original signature.
		altPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"hacker","iss":"https://issuer.example","aud":"my-aud","exp":1700000060}`))
		firstDot := 0
		secondDot := 0
		for i := range tok {
			if tok[i] == '.' {
				if firstDot == 0 {
					firstDot = i
				} else {
					secondDot = i
					break
				}
			}
		}
		tamperedPayload := tok[:firstDot+1] + altPayload + tok[secondDot:]
		if _, err := v.VerifyToken(context.Background(), tamperedPayload); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("tampered payload err = %v, want ErrInvalidToken", err)
		}
	})

	t.Run("wrong key type and curve mismatch", func(t *testing.T) {
		// Sign with RSA but point kid to EC key.
		tokRSAOnEC := signJWT(t, "RS256", "ec-256", rsaKey, validClaims())
		if _, err := v.VerifyToken(context.Background(), tokRSAOnEC); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("rsa on ec err = %v, want ErrInvalidToken", err)
		}

		// Sign with P-256 (ES256) but point kid to P-384 key.
		tokCurveMismatch := signJWT(t, "ES256", "ec-384", p256Key, validClaims())
		if _, err := v.VerifyToken(context.Background(), tokCurveMismatch); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("curve mismatch err = %v, want ErrInvalidToken", err)
		}
	})

	t.Run("expired and clock skew", func(t *testing.T) {
		c := validClaims()
		c["exp"] = now.Add(-29 * time.Second).Unix()
		tokWithinSkew := signJWT(t, "RS256", "rsa-1", rsaKey, c)
		if uid, err := v.VerifyToken(context.Background(), tokWithinSkew); err != nil || uid != "sub-1" {
			t.Fatalf("within clock skew err = %v, uid = %q", err, uid)
		}

		c["exp"] = now.Add(-30 * time.Second).Unix()
		tokAtBoundary := signJWT(t, "RS256", "rsa-1", rsaKey, c)
		if _, err := v.VerifyToken(context.Background(), tokAtBoundary); !errors.Is(err, ErrTokenExpired) {
			t.Fatalf("at boundary err = %v, want ErrTokenExpired", err)
		}

		cNoExp := map[string]any{"sub": "sub-1", "iss": "https://issuer.example", "aud": "my-aud"}
		tokNoExp := signJWT(t, "RS256", "rsa-1", rsaKey, cNoExp)
		if _, err := v.VerifyToken(context.Background(), tokNoExp); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("missing exp err = %v, want ErrInvalidToken", err)
		}
	})

	t.Run("nbf future and clock skew", func(t *testing.T) {
		c := validClaims()
		c["nbf"] = now.Add(30 * time.Second).Unix()
		tokWithinSkew := signJWT(t, "ES256", "ec-256", p256Key, c)
		if uid, err := v.VerifyToken(context.Background(), tokWithinSkew); err != nil || uid != "sub-1" {
			t.Fatalf("nbf within skew err = %v, uid = %q", err, uid)
		}

		c["nbf"] = now.Add(31 * time.Second).Unix()
		tokTooEarly := signJWT(t, "ES256", "ec-256", p256Key, c)
		if _, err := v.VerifyToken(context.Background(), tokTooEarly); !errors.Is(err, ErrTokenNotYetValid) {
			t.Fatalf("nbf future err = %v, want ErrTokenNotYetValid", err)
		}
	})

	t.Run("issuer mismatch", func(t *testing.T) {
		c := validClaims()
		c["iss"] = "https://evil.example"
		tok := signJWT(t, "RS256", "rsa-1", rsaKey, c)
		if _, err := v.VerifyToken(context.Background(), tok); !errors.Is(err, ErrInvalidIssuer) {
			t.Fatalf("err = %v, want ErrInvalidIssuer", err)
		}
	})

	t.Run("audience string and array", func(t *testing.T) {
		c := validClaims()
		c["aud"] = []string{"other", "my-aud"}
		tokArrMatch := signJWT(t, "RS256", "rsa-1", rsaKey, c)
		if uid, err := v.VerifyToken(context.Background(), tokArrMatch); err != nil || uid != "sub-1" {
			t.Fatalf("aud array match err = %v, uid = %q", err, uid)
		}

		c["aud"] = []string{"other", "nope"}
		tokArrMismatch := signJWT(t, "RS256", "rsa-1", rsaKey, c)
		if _, err := v.VerifyToken(context.Background(), tokArrMismatch); !errors.Is(err, ErrInvalidAudience) {
			t.Fatalf("aud array mismatch err = %v, want ErrInvalidAudience", err)
		}

		c["aud"] = "wrong-aud"
		tokStrMismatch := signJWT(t, "RS256", "rsa-1", rsaKey, c)
		if _, err := v.VerifyToken(context.Background(), tokStrMismatch); !errors.Is(err, ErrInvalidAudience) {
			t.Fatalf("aud string mismatch err = %v, want ErrInvalidAudience", err)
		}
	})

	t.Run("subject fallback sub -> uid -> user_id -> missing", func(t *testing.T) {
		c := validClaims()
		c["uid"] = "uid-2"
		c["user_id"] = "user-id-3"
		if uid, err := v.VerifyToken(context.Background(), signJWT(t, "RS256", "rsa-1", rsaKey, c)); err != nil || uid != "sub-1" {
			t.Fatalf("prefer sub: got (%q, %v)", uid, err)
		}

		delete(c, "sub")
		if uid, err := v.VerifyToken(context.Background(), signJWT(t, "RS256", "rsa-1", rsaKey, c)); err != nil || uid != "uid-2" {
			t.Fatalf("fallback uid: got (%q, %v)", uid, err)
		}

		delete(c, "uid")
		if uid, err := v.VerifyToken(context.Background(), signJWT(t, "RS256", "rsa-1", rsaKey, c)); err != nil || uid != "user-id-3" {
			t.Fatalf("fallback user_id: got (%q, %v)", uid, err)
		}

		delete(c, "user_id")
		if _, err := v.VerifyToken(context.Background(), signJWT(t, "RS256", "rsa-1", rsaKey, c)); !errors.Is(err, ErrMissingSubject) {
			t.Fatalf("missing subject err = %v, want ErrMissingSubject", err)
		}
	})

	t.Run("empty kid rejected when multiple keys cached", func(t *testing.T) {
		tok := signJWT(t, "RS256", "", rsaKey, validClaims())
		if _, err := v.VerifyToken(context.Background(), tok); !errors.Is(err, ErrKeyNotFound) {
			t.Fatalf("empty kid with multi-key err = %v, want ErrKeyNotFound", err)
		}
	})
}

func TestJWKSVerifier_CachingAndRotation(t *testing.T) {
	rsa1, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa2, _ := rsa.GenerateKey(rand.Reader, 2048)

	ks := &testKeySet{
		keys:         []map[string]any{rsaJWK("k1", &rsa1.PublicKey)},
		cacheControl: "public, max-age=120",
	}
	srv := httptest.NewServer(ks.handler())
	defer srv.Close()

	var currentTime atomic.Int64
	currentTime.Store(1700000000)
	nowFn := func() time.Time { return time.Unix(currentTime.Load(), 0) }

	v, err := NewJWKSVerifier(JWKSConfig{
		JWKSURL:            srv.URL,
		MinRefreshInterval: 10 * time.Second,
		Now:                nowFn,
	})
	if err != nil {
		t.Fatalf("NewJWKSVerifier: %v", err)
	}

	claims := map[string]any{
		"sub": "u1",
		"exp": int64(1700010000),
	}

	// Empty kid works when cache has exactly one key.
	tokEmptyKid := signJWT(t, "RS256", "", rsa1, claims)
	if uid, err := v.VerifyToken(context.Background(), tokEmptyKid); err != nil || uid != "u1" {
		t.Fatalf("empty kid single key = (%q, %v)", uid, err)
	}
	if got := ks.fetchCount.Load(); got != 1 {
		t.Fatalf("fetchCount = %d, want 1", got)
	}

	// Subsequent verification within Cache-Control max-age=120 uses cache.
	currentTime.Add(60)
	tokK1 := signJWT(t, "RS256", "k1", rsa1, claims)
	if _, err := v.VerifyToken(context.Background(), tokK1); err != nil {
		t.Fatalf("cached k1: %v", err)
	}
	if got := ks.fetchCount.Load(); got != 1 {
		t.Fatalf("fetchCount = %d, want 1", got)
	}

	// Unknown kid within MinRefreshInterval (lastRefresh was at t+0, now at t+60 >= 10s,
	// so first unknown kid refreshes, then a second unknown kid within 10s is rate-limited).
	tokUnknown := signJWT(t, "RS256", "unknown", rsa2, claims)
	if _, err := v.VerifyToken(context.Background(), tokUnknown); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("unknown kid err = %v, want ErrKeyNotFound", err)
	}
	if got := ks.fetchCount.Load(); got != 2 {
		t.Fatalf("fetchCount after unknown kid = %d, want 2", got)
	}

	// Rotate key immediately (still within 10s MinRefreshInterval).
	ks.setKeys([]map[string]any{
		rsaJWK("k1", &rsa1.PublicKey),
		rsaJWK("k2", &rsa2.PublicKey),
	})
	tokK2 := signJWT(t, "RS256", "k2", rsa2, claims)
	if _, err := v.VerifyToken(context.Background(), tokK2); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("rate-limited rotation err = %v, want ErrKeyNotFound", err)
	}
	if got := ks.fetchCount.Load(); got != 2 {
		t.Fatalf("fetchCount should remain 2 during MinRefreshInterval, got %d", got)
	}

	// Advance past MinRefreshInterval -> triggers refresh and finds rotated key k2.
	currentTime.Add(11)
	if uid, err := v.VerifyToken(context.Background(), tokK2); err != nil || uid != "u1" {
		t.Fatalf("rotated k2 = (%q, %v)", uid, err)
	}
	if got := ks.fetchCount.Load(); got != 3 {
		t.Fatalf("fetchCount = %d, want 3", got)
	}

	// Advance past Cache-Control max-age=120 -> cache expires and refreshes automatically.
	currentTime.Add(121)
	if uid, err := v.VerifyToken(context.Background(), tokK2); err != nil || uid != "u1" {
		t.Fatalf("post-expiry k2 = (%q, %v)", uid, err)
	}
	if got := ks.fetchCount.Load(); got != 4 {
		t.Fatalf("fetchCount = %d, want 4", got)
	}
}

func TestParseCacheControlTTLClamping(t *testing.T) {
	fallback := 30 * time.Minute
	if got := parseCacheControlTTL([]string{"public, max-age=1"}, fallback); got != 10*time.Second {
		t.Fatalf("clamped min = %v, want 10s", got)
	}
	if got := parseCacheControlTTL([]string{"max-age=999999"}, fallback); got != 24*time.Hour {
		t.Fatalf("clamped max = %v, want 24h", got)
	}
	if got := parseCacheControlTTL([]string{`MAX-AGE="3600"`}, fallback); got != time.Hour {
		t.Fatalf("parsed max-age = %v, want 1h", got)
	}
	if got := parseCacheControlTTL([]string{"no-store"}, fallback); got != fallback {
		t.Fatalf("missing max-age = %v, want %v", got, fallback)
	}
}

func TestNewFirebaseVerifier(t *testing.T) {
	if _, err := NewFirebaseVerifier("  "); err == nil {
		t.Fatal("expected error for empty projectID")
	}

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ks := &testKeySet{
		keys: []map[string]any{rsaJWK("fb-1", &rsaKey.PublicKey)},
	}
	srv := httptest.NewServer(ks.handler())
	defer srv.Close()

	now := time.Unix(1700000000, 0)
	v, err := NewFirebaseVerifier("my-proj", func(cfg *JWKSConfig) {
		cfg.JWKSURL = srv.URL
		cfg.Now = func() time.Time { return now }
	})
	if err != nil {
		t.Fatalf("NewFirebaseVerifier: %v", err)
	}

	tok := signJWT(t, "RS256", "fb-1", rsaKey, map[string]any{
		"sub": "firebase-uid-99",
		"iss": "https://securetoken.google.com/my-proj",
		"aud": "my-proj",
		"exp": now.Add(time.Hour).Unix(),
	})
	uid, err := v.VerifyToken(context.Background(), tok)
	if err != nil || uid != "firebase-uid-99" {
		t.Fatalf("VerifyToken = (%q, %v), want (firebase-uid-99, nil)", uid, err)
	}

	badIss := signJWT(t, "RS256", "fb-1", rsaKey, map[string]any{
		"sub": "firebase-uid-99",
		"iss": "https://securetoken.google.com/other-proj",
		"aud": "my-proj",
		"exp": now.Add(time.Hour).Unix(),
	})
	if _, err := v.VerifyToken(context.Background(), badIss); !errors.Is(err, ErrInvalidIssuer) {
		t.Fatalf("badIss err = %v, want ErrInvalidIssuer", err)
	}
}

func TestJWKSVerifier_ConcurrencyRace(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	ks := &testKeySet{
		keys: []map[string]any{
			rsaJWK("r1", &rsaKey.PublicKey),
			ecJWK("e1", &ecKey.PublicKey),
		},
	}
	srv := httptest.NewServer(ks.handler())
	defer srv.Close()

	now := time.Unix(1700000000, 0)
	v, err := NewJWKSVerifier(JWKSConfig{
		JWKSURL:  srv.URL,
		Issuer:   "https://issuer.example",
		Audience: "conc-aud",
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSVerifier: %v", err)
	}

	tokRSA := signJWT(t, "RS256", "r1", rsaKey, map[string]any{
		"sub": "u-rsa",
		"iss": "https://issuer.example",
		"aud": "conc-aud",
		"exp": now.Add(time.Hour).Unix(),
	})
	tokEC := signJWT(t, "ES256", "e1", ecKey, map[string]any{
		"sub": "u-ec",
		"iss": "https://issuer.example",
		"aud": []string{"conc-aud"},
		"exp": now.Add(time.Hour).Unix(),
	})

	const workers = 32
	const iters = 20
	var wg sync.WaitGroup
	wg.Add(workers)
	for g := range workers {
		go func(id int) {
			defer wg.Done()
			for i := range iters {
				if (id+i)%2 == 0 {
					uid, err := v.VerifyToken(context.Background(), tokRSA)
					if err != nil || uid != "u-rsa" {
						t.Errorf("worker %d: got (%q, %v), want (u-rsa, nil)", id, uid, err)
						return
					}
				} else {
					uid, err := v.VerifyToken(context.Background(), tokEC)
					if err != nil || uid != "u-ec" {
						t.Errorf("worker %d: got (%q, %v), want (u-ec, nil)", id, uid, err)
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()

	// Single-flight refresh mutex should ensure cold-start only fetched JWKS once.
	if got := ks.fetchCount.Load(); got != 1 {
		t.Fatalf("cold-start concurrent fetchCount = %d, want 1", got)
	}
}

func TestJWKSVerifier_ConfigAndFetchErrors(t *testing.T) {
	for _, badURL := range []string{"", "   ", "ftp://example.com/jwks", "/relative/path"} {
		if _, err := NewJWKSVerifier(JWKSConfig{JWKSURL: badURL}); err == nil {
			t.Fatalf("expected error for JWKSURL=%q", badURL)
		}
	}

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errSrv.Close()

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	tok := signJWT(t, "RS256", "k1", rsaKey, map[string]any{"sub": "u1", "exp": time.Now().Add(time.Minute).Unix()})

	v, err := NewJWKSVerifier(JWKSConfig{JWKSURL: errSrv.URL})
	if err != nil {
		t.Fatalf("NewJWKSVerifier: %v", err)
	}
	if _, err := v.VerifyToken(context.Background(), tok); err == nil {
		t.Fatal("expected error when JWKS endpoint returns 500")
	}

	badJSONSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"not_keys":[]}`))
	}))
	defer badJSONSrv.Close()

	v2, err := NewJWKSVerifier(JWKSConfig{JWKSURL: badJSONSrv.URL})
	if err != nil {
		t.Fatalf("NewJWKSVerifier: %v", err)
	}
	if _, err := v2.VerifyToken(context.Background(), tok); err == nil {
		t.Fatal("expected error when JWKS JSON lacks keys array")
	}
}
