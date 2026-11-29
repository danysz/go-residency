// Package auth provides zero-PII token verification interfaces and
// implementations, including static verifiers and JWKS-backed JWT/JWS
// verification compatible with Firebase Auth and standard OIDC providers.
package auth

import (
	"context"
	"errors"
)

var (
	// ErrInvalidToken indicates the token is malformed, empty, or failed signature verification.
	ErrInvalidToken = errors.New("auth: invalid token")

	// ErrTokenExpired indicates the token's exp claim is missing or in the past beyond allowed clock skew.
	ErrTokenExpired = errors.New("auth: token expired")

	// ErrTokenNotYetValid indicates the token's nbf claim is in the future beyond allowed clock skew.
	ErrTokenNotYetValid = errors.New("auth: token not yet valid")

	// ErrInvalidIssuer indicates the token's iss claim does not match the expected issuer.
	ErrInvalidIssuer = errors.New("auth: invalid issuer")

	// ErrInvalidAudience indicates the token's aud claim does not match the expected audience.
	ErrInvalidAudience = errors.New("auth: invalid audience")

	// ErrMissingSubject indicates the token lacks a non-empty subject identifier (sub, uid, or user_id).
	ErrMissingSubject = errors.New("auth: missing subject")

	// ErrKeyNotFound indicates no matching verification key was found in the JWKS cache.
	ErrKeyNotFound = errors.New("auth: key not found")

	// ErrUnsupportedAlgorithm indicates the token uses an unsupported or disallowed signing algorithm.
	ErrUnsupportedAlgorithm = errors.New("auth: unsupported algorithm")
)

// TokenVerifier verifies a raw authentication token and returns the opaque
// user identifier (uid/sub). Implementations must not extract, store, or
// return PII.
type TokenVerifier interface {
	VerifyToken(ctx context.Context, rawToken string) (uid string, err error)
}

// TokenVerifierFunc is a function adapter that implements TokenVerifier.
type TokenVerifierFunc func(ctx context.Context, rawToken string) (string, error)

// VerifyToken calls f(ctx, rawToken). If f is nil, it returns ErrInvalidToken.
func (f TokenVerifierFunc) VerifyToken(ctx context.Context, rawToken string) (string, error) {
	if f == nil {
		return "", ErrInvalidToken
	}
	return f(ctx, rawToken)
}

// StaticVerifier is an in-memory TokenVerifier backed by a static map of
// token -> uid. It is intended for tests and local development.
type StaticVerifier struct {
	tokens map[string]string
}

// NewStaticVerifier creates a StaticVerifier with a defensive copy of tokens.
// Empty token keys or empty uid values are ignored.
func NewStaticVerifier(tokens map[string]string) *StaticVerifier {
	copied := make(map[string]string, len(tokens))
	for tok, uid := range tokens {
		if tok != "" && uid != "" {
			copied[tok] = uid
		}
	}
	return &StaticVerifier{tokens: copied}
}

// VerifyToken returns the uid associated with rawToken, or ErrInvalidToken if
// rawToken is empty or unknown.
func (s *StaticVerifier) VerifyToken(ctx context.Context, rawToken string) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	if s == nil || rawToken == "" {
		return "", ErrInvalidToken
	}
	uid, ok := s.tokens[rawToken]
	if !ok || uid == "" {
		return "", ErrInvalidToken
	}
	return uid, nil
}
