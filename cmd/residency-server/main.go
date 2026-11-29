// Command residency-server runs the standalone HTTP control-plane server for
// multi-region data residency discovery, resolution, and binding management.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/danysz/go-residency"
	"github.com/danysz/go-residency/auth"
	"github.com/danysz/go-residency/hmacauth"
	"github.com/danysz/go-residency/server"
	"github.com/danysz/go-residency/store"
)

const (
	defaultPort                = "8080"
	defaultRegionsCacheTTL     = 5 * time.Minute
	defaultFirestoreDatabaseID = "(default)"
	shutdownTimeout            = 10 * time.Second

	storeBackendMemory    = "memory"
	storeBackendFirestore = "firestore"
)

type config struct {
	Port                      string
	Regions                   []residency.Region
	HMACSecret                string
	StoreBackend              string
	FirestoreProjectID        string
	FirestoreDatabaseID       string
	FirestoreCollectionPrefix string
	FirebaseProjectID         string
	JWKSURL                   string
	JWTIssuer                 string
	JWTAudience               string
	RegionsCacheTTL           time.Duration
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		logger.Error("failed to load configuration", "error", err)
		os.Exit(1)
	}

	handler, err := buildHandler(cfg, logger)
	if err != nil {
		logger.Error("failed to build HTTP handler", "error", err)
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting residency server",
			"addr", srv.Addr,
			"store_backend", cfg.StoreBackend,
			"regions_count", len(cfg.Regions),
			"hmac_enabled", cfg.HMACSecret != "",
			"verifier_enabled", cfg.FirebaseProjectID != "" || cfg.JWKSURL != "",
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			logger.Error("residency server failed", "error", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		stop()
		logger.Info("shutting down residency server")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
			os.Exit(1)
		}
		logger.Info("residency server stopped")
	}
}

func loadConfig(getenv func(string) string) (config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}

	port := strings.TrimSpace(getenv("PORT"))
	if port == "" {
		port = defaultPort
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return config{}, fmt.Errorf("invalid PORT %q: must be an integer between 1 and 65535", port)
	}

	regions, err := loadRegions(getenv)
	if err != nil {
		return config{}, err
	}

	backend := strings.ToLower(strings.TrimSpace(getenv("STORE_BACKEND")))
	if backend == "" {
		backend = storeBackendMemory
	}

	var fsProjectID, fsDatabaseID, fsPrefix string
	switch backend {
	case storeBackendMemory:
	case storeBackendFirestore:
		fsProjectID = strings.TrimSpace(getenv("FIRESTORE_PROJECT_ID"))
		if fsProjectID == "" {
			return config{}, errors.New("FIRESTORE_PROJECT_ID is required when STORE_BACKEND is firestore")
		}
		fsDatabaseID = strings.TrimSpace(getenv("FIRESTORE_DATABASE_ID"))
		if fsDatabaseID == "" {
			fsDatabaseID = defaultFirestoreDatabaseID
		}
		fsPrefix = strings.TrimSpace(getenv("FIRESTORE_COLLECTION_PREFIX"))
	default:
		return config{}, fmt.Errorf("unsupported STORE_BACKEND %q: must be %q or %q", backend, storeBackendMemory, storeBackendFirestore)
	}

	firebaseProjectID := strings.TrimSpace(getenv("FIREBASE_PROJECT_ID"))
	jwksURL := strings.TrimSpace(getenv("JWKS_URL"))
	if firebaseProjectID != "" && jwksURL != "" {
		return config{}, errors.New("FIREBASE_PROJECT_ID and JWKS_URL cannot both be set")
	}

	regionsCacheTTL := defaultRegionsCacheTTL
	if rawTTL := strings.TrimSpace(getenv("REGIONS_CACHE_TTL")); rawTTL != "" {
		d, err := time.ParseDuration(rawTTL)
		if err != nil || d <= 0 {
			return config{}, fmt.Errorf("invalid REGIONS_CACHE_TTL %q: must be a positive duration", rawTTL)
		}
		regionsCacheTTL = d
	}

	return config{
		Port:                      port,
		Regions:                   regions,
		HMACSecret:                getenv("HMAC_SECRET"),
		StoreBackend:              backend,
		FirestoreProjectID:        fsProjectID,
		FirestoreDatabaseID:       fsDatabaseID,
		FirestoreCollectionPrefix: fsPrefix,
		FirebaseProjectID:         firebaseProjectID,
		JWKSURL:                   jwksURL,
		JWTIssuer:                 strings.TrimSpace(getenv("JWT_ISSUER")),
		JWTAudience:               strings.TrimSpace(getenv("JWT_AUDIENCE")),
		RegionsCacheTTL:           regionsCacheTTL,
	}, nil
}

func loadRegions(getenv func(string) string) ([]residency.Region, error) {
	regionsJSON := strings.TrimSpace(getenv("REGIONS_JSON"))
	regionsFile := strings.TrimSpace(getenv("REGIONS_FILE"))

	var raw []byte
	switch {
	case regionsJSON != "":
		raw = []byte(regionsJSON)
	case regionsFile != "":
		data, err := os.ReadFile(regionsFile)
		if err != nil {
			return nil, fmt.Errorf("read REGIONS_FILE %q: %w", regionsFile, err)
		}
		raw = data
	default:
		return nil, errors.New("REGIONS_JSON or REGIONS_FILE is required")
	}

	var regions []residency.Region
	if err := json.Unmarshal(raw, &regions); err != nil {
		return nil, fmt.Errorf("parse regions JSON: %w", err)
	}
	if len(regions) == 0 {
		return nil, errors.New("regions configuration must contain at least one region")
	}
	if _, err := residency.NewRegistry(regions); err != nil {
		return nil, fmt.Errorf("validate regions: %w", err)
	}
	return regions, nil
}

func buildHandler(cfg config, logger *slog.Logger) (http.Handler, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if len(cfg.Regions) == 0 {
		return nil, errors.New("regions configuration must contain at least one region")
	}

	registry, err := residency.NewRegistry(cfg.Regions)
	if err != nil {
		return nil, fmt.Errorf("init region registry: %w", err)
	}

	st, err := buildStore(cfg)
	if err != nil {
		return nil, err
	}

	var signer *hmacauth.Signer
	if cfg.HMACSecret != "" {
		signer, err = hmacauth.NewSigner([]byte(cfg.HMACSecret))
		if err != nil {
			return nil, fmt.Errorf("init hmac signer: %w", err)
		}
	}

	verifier, err := buildVerifier(cfg)
	if err != nil {
		return nil, err
	}

	srv, err := server.New(server.Config{
		Registry:        registry,
		Store:           st,
		Verifier:        verifier,
		HMAC:            signer,
		RegionsCacheTTL: cfg.RegionsCacheTTL,
		Logger:          logger,
	})
	if err != nil {
		return nil, fmt.Errorf("init server: %w", err)
	}
	return srv, nil
}

func buildStore(cfg config) (store.Store, error) {
	backend := strings.ToLower(strings.TrimSpace(cfg.StoreBackend))
	if backend == "" {
		backend = storeBackendMemory
	}

	switch backend {
	case storeBackendMemory:
		return store.NewMemoryStore(), nil
	case storeBackendFirestore:
		fsStore, err := store.NewFirestoreStore(store.FirestoreConfig{
			ProjectID:        cfg.FirestoreProjectID,
			DatabaseID:       cfg.FirestoreDatabaseID,
			CollectionPrefix: cfg.FirestoreCollectionPrefix,
		})
		if err != nil {
			return nil, fmt.Errorf("init firestore store: %w", err)
		}
		return fsStore, nil
	default:
		return nil, fmt.Errorf("unsupported STORE_BACKEND %q: must be %q or %q", backend, storeBackendMemory, storeBackendFirestore)
	}
}

func buildVerifier(cfg config) (auth.TokenVerifier, error) {
	if cfg.FirebaseProjectID != "" && cfg.JWKSURL != "" {
		return nil, errors.New("FIREBASE_PROJECT_ID and JWKS_URL cannot both be set")
	}
	switch {
	case cfg.FirebaseProjectID != "":
		v, err := auth.NewFirebaseVerifier(cfg.FirebaseProjectID)
		if err != nil {
			return nil, fmt.Errorf("init firebase verifier: %w", err)
		}
		return v, nil
	case cfg.JWKSURL != "":
		v, err := auth.NewJWKSVerifier(auth.JWKSConfig{
			JWKSURL:  cfg.JWKSURL,
			Issuer:   cfg.JWTIssuer,
			Audience: cfg.JWTAudience,
		})
		if err != nil {
			return nil, fmt.Errorf("init jwks verifier: %w", err)
		}
		return v, nil
	default:
		return nil, nil
	}
}
