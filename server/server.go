// Package server implements the HTTP API server for multi-region data residency
// discovery, resolution, and administrative binding management.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/danysz/go-residency"
	"github.com/danysz/go-residency/auth"
	"github.com/danysz/go-residency/hmacauth"
	"github.com/danysz/go-residency/store"
)

const (
	defaultRegionsCacheTTL = 5 * time.Minute
	maxRequestBodyBytes    = 1 << 20
)

// Config configures a residency HTTP Server.
type Config struct {
	// Registry is the configured region registry (required).
	Registry *residency.Registry

	// Store persists user bindings, domain bindings, and link redirects (required).
	Store store.Store

	// Verifier validates Bearer tokens for GET /v1/resolve/user (optional).
	// If nil, GET /v1/resolve/user returns 503 Service Unavailable.
	Verifier auth.TokenVerifier

	// HMAC authenticates PUT /v1/bindings/... requests (optional).
	// If nil, PUT /v1/bindings/... endpoints return 503 Service Unavailable.
	HMAC *hmacauth.Signer

	// RegionsCacheTTL controls the Cache-Control max-age header on GET /v1/regions.
	// Defaults to 5 minutes when zero or negative.
	RegionsCacheTTL time.Duration

	// Logger receives operational error logs without PII or tokens.
	// Defaults to slog.Default() when nil.
	Logger *slog.Logger
}

// Server serves the residency HTTP API and implements http.Handler.
type Server struct {
	registry        *residency.Registry
	store           store.Store
	verifier        auth.TokenVerifier
	hmac            *hmacauth.Signer
	regionsCacheTTL time.Duration
	logger          *slog.Logger
	mux             *http.ServeMux
}

// New validates cfg and constructs a configured Server.
func New(cfg Config) (*Server, error) {
	if cfg.Registry == nil {
		return nil, fmt.Errorf("%w: registry must not be nil", residency.ErrInvalidInput)
	}
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: store must not be nil", residency.ErrInvalidInput)
	}
	if cfg.RegionsCacheTTL <= 0 {
		cfg.RegionsCacheTTL = defaultRegionsCacheTTL
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	s := &Server{
		registry:        cfg.Registry,
		store:           cfg.Store,
		verifier:        cfg.Verifier,
		hmac:            cfg.HMAC,
		regionsCacheTTL: cfg.RegionsCacheTTL,
		logger:          cfg.Logger,
		mux:             http.NewServeMux(),
	}

	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /v1/regions", s.handleRegions)
	s.mux.HandleFunc("GET /v1/resolve/user", s.handleResolveUser)
	s.mux.HandleFunc("GET /v1/resolve/domain", s.handleResolveDomain)
	s.mux.HandleFunc("GET /v1/resolve/link/{code}", s.handleResolveLink)

	s.mux.Handle("PUT /v1/bindings/user/{uid}", s.requireHMAC(http.HandlerFunc(s.handlePutUserBinding)))
	s.mux.Handle("PUT /v1/bindings/domain/{host}", s.requireHMAC(http.HandlerFunc(s.handlePutDomainBinding)))
	s.mux.Handle("PUT /v1/bindings/link-redirect/{code}", s.requireHMAC(http.HandlerFunc(s.handlePutLinkRedirect)))

	return s, nil
}

// ServeHTTP dispatches incoming HTTP requests to the registered routes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.mux == nil {
		writeError(w, http.StatusServiceUnavailable, "service unavailable")
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) requireHMAC(next http.Handler) http.Handler {
	if s.hmac == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeError(w, http.StatusServiceUnavailable, "hmac authentication not configured")
		})
	}
	return s.hmac.Middleware(next)
}

type errorResponse struct {
	Error string `json:"error"`
}

type healthResponse struct {
	Status string `json:"status"`
}

type regionsResponse struct {
	Regions []residency.Region `json:"regions"`
}

type resolveUserResponse struct {
	UID     string   `json:"uid"`
	Regions []string `json:"regions"`
	Primary string   `json:"primary"`
}

type resolveDomainResponse struct {
	Host       string `json:"host"`
	Region     string `json:"region"`
	APIURL     string `json:"apiUrl"`
	BookingURL string `json:"bookingUrl"`
}

type userBindingRequest struct {
	Region  string `json:"region"`
	Action  string `json:"action"`
	Primary bool   `json:"primary"`
}

type domainBindingRequest struct {
	Region string `json:"region"`
	Action string `json:"action"`
}

type linkRedirectRequest struct {
	TargetRegion string `json:"targetRegion"`
	Action       string `json:"action"`
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, healthResponse{Status: "ok"})
}

func (s *Server) handleRegions(w http.ResponseWriter, _ *http.Request) {
	regions := s.registry.Active()
	if regions == nil {
		regions = []residency.Region{}
	}
	maxAge := int64(s.regionsCacheTTL / time.Second)
	w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", maxAge))
	writeJSON(w, http.StatusOK, regionsResponse{Regions: regions})
}

func (s *Server) handleResolveUser(w http.ResponseWriter, r *http.Request) {
	if s.verifier == nil {
		writeError(w, http.StatusServiceUnavailable, "token verifier not configured")
		return
	}

	token, ok := extractBearerToken(r.Header.Get("Authorization"))
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	uid, err := s.verifier.VerifyToken(r.Context(), token)
	if err != nil || strings.TrimSpace(uid) == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	b, err := s.store.GetUserBinding(r.Context(), uid)
	if err != nil {
		if errors.Is(err, residency.ErrNotFound) {
			writeJSON(w, http.StatusOK, resolveUserResponse{
				UID:     uid,
				Regions: []string{},
				Primary: "",
			})
			return
		}
		s.logger.ErrorContext(r.Context(), "failed to get user binding", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	regions := b.Regions
	if regions == nil {
		regions = []string{}
	}
	writeJSON(w, http.StatusOK, resolveUserResponse{
		UID:     b.UID,
		Regions: regions,
		Primary: b.Primary,
	})
}

func (s *Server) handleResolveDomain(w http.ResponseWriter, r *http.Request) {
	host := residency.NormalizeHost(r.URL.Query().Get("host"))
	if host == "" {
		writeError(w, http.StatusBadRequest, "missing or invalid host")
		return
	}

	b, err := s.store.GetDomainBinding(r.Context(), host)
	if err != nil {
		if errors.Is(err, residency.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		s.logger.ErrorContext(r.Context(), "failed to get domain binding", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	reg, ok := s.registry.Get(b.Region)
	if !ok {
		writeError(w, http.StatusNotFound, "region not found")
		return
	}

	writeJSON(w, http.StatusOK, resolveDomainResponse{
		Host:       b.Host,
		Region:     b.Region,
		APIURL:     reg.APIURL,
		BookingURL: reg.BookingURL,
	})
}

func (s *Server) handleResolveLink(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	if code == "" {
		writeError(w, http.StatusBadRequest, "missing code")
		return
	}

	var targetRegion string
	redir, err := s.store.GetLinkRedirect(r.Context(), code)
	switch {
	case err == nil:
		targetRegion = redir.TargetRegion
	case errors.Is(err, residency.ErrNotFound):
		targetRegion, _, _ = residency.DecodeCodeWithRegistry(code, s.registry)
	default:
		s.logger.ErrorContext(r.Context(), "failed to get link redirect", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	reg, ok := s.registry.Get(targetRegion)
	if !ok || reg.BookingURL == "" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	targetURL := strings.TrimRight(reg.BookingURL, "/") + "/s/" + url.PathEscape(code)
	http.Redirect(w, r, targetURL, http.StatusFound)
}

func (s *Server) handlePutUserBinding(w http.ResponseWriter, r *http.Request) {
	uid := strings.TrimSpace(r.PathValue("uid"))
	if uid == "" {
		writeError(w, http.StatusBadRequest, "missing uid")
		return
	}

	var req userBindingRequest
	if !decodeRequestJSON(w, r, &req) {
		return
	}

	action, ok := parseBindingAction(req.Action)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid action")
		return
	}

	normRegion := residency.NormalizeRegionID(req.Region)
	switch action {
	case "add":
		if !s.registry.Has(normRegion) {
			writeError(w, http.StatusBadRequest, "invalid or unknown region")
			return
		}
		b, err := s.store.BindUserRegion(r.Context(), uid, normRegion, req.Primary)
		if err != nil {
			s.handleStoreError(w, r, "bind user region", err)
			return
		}
		if b.Regions == nil {
			b.Regions = []string{}
		}
		writeJSON(w, http.StatusOK, b)

	case "remove":
		b, err := s.store.UnbindUserRegion(r.Context(), uid, normRegion)
		if err != nil {
			s.handleStoreError(w, r, "unbind user region", err)
			return
		}
		if b.Regions == nil {
			b.Regions = []string{}
		}
		writeJSON(w, http.StatusOK, b)
	}
}

func (s *Server) handlePutDomainBinding(w http.ResponseWriter, r *http.Request) {
	host := residency.NormalizeHost(r.PathValue("host"))
	if host == "" {
		writeError(w, http.StatusBadRequest, "missing or invalid host")
		return
	}

	var req domainBindingRequest
	if !decodeRequestJSON(w, r, &req) {
		return
	}

	action, ok := parseBindingAction(req.Action)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid action")
		return
	}

	switch action {
	case "add":
		normRegion := residency.NormalizeRegionID(req.Region)
		if !s.registry.Has(normRegion) {
			writeError(w, http.StatusBadRequest, "invalid or unknown region")
			return
		}
		b, err := s.store.PutDomainBinding(r.Context(), host, normRegion)
		if err != nil {
			s.handleStoreError(w, r, "put domain binding", err)
			return
		}
		writeJSON(w, http.StatusOK, b)

	case "remove":
		err := s.store.DeleteDomainBinding(r.Context(), host)
		if err != nil {
			s.handleStoreError(w, r, "delete domain binding", err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handlePutLinkRedirect(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	if code == "" {
		writeError(w, http.StatusBadRequest, "missing code")
		return
	}

	var req linkRedirectRequest
	if !decodeRequestJSON(w, r, &req) {
		return
	}

	action, ok := parseBindingAction(req.Action)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid action")
		return
	}

	switch action {
	case "add":
		normRegion := residency.NormalizeRegionID(req.TargetRegion)
		if !s.registry.Has(normRegion) {
			writeError(w, http.StatusBadRequest, "invalid or unknown region")
			return
		}
		redir, err := s.store.PutLinkRedirect(r.Context(), code, normRegion)
		if err != nil {
			s.handleStoreError(w, r, "put link redirect", err)
			return
		}
		writeJSON(w, http.StatusOK, redir)

	case "remove":
		err := s.store.DeleteLinkRedirect(r.Context(), code)
		if err != nil {
			s.handleStoreError(w, r, "delete link redirect", err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleStoreError(w http.ResponseWriter, r *http.Request, op string, err error) {
	switch {
	case errors.Is(err, residency.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, residency.ErrInvalidInput), errors.Is(err, residency.ErrInvalidRegion):
		writeError(w, http.StatusBadRequest, "invalid request")
	default:
		s.logger.ErrorContext(r.Context(), "store operation failed", "op", op, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

func extractBearerToken(header string) (string, bool) {
	fields := strings.Fields(header)
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
		return "", false
	}
	return fields[1], true
}

func parseBindingAction(raw string) (string, bool) {
	action := strings.TrimSpace(raw)
	if action == "" {
		return "add", true
	}
	if action == "add" || action == "remove" {
		return action, true
	}
	return "", false
}

func decodeRequestJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	limited := http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(limited)
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"internal error"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}
