package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/danysz/go-residency"
)

type mockFirestoreServer struct {
	mu           sync.Mutex
	docs         map[string]fsDocument
	version      int
	requireToken string
	patchHook    func(attempt int, path string, r *http.Request) int
	patchCalls   atomic.Int32
	lastPaths    []string
}

func newMockFirestoreServer(requireToken string) *mockFirestoreServer {
	return &mockFirestoreServer{
		docs:         make(map[string]fsDocument),
		requireToken: requireToken,
	}
}

func (m *mockFirestoreServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if m.requireToken != "" {
		want := "Bearer " + m.requireToken
		if got := r.Header.Get("Authorization"); got != want {
			writeFSError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "missing or invalid bearer token")
			return
		}
	}

	path := r.URL.EscapedPath()
	m.mu.Lock()
	m.lastPaths = append(m.lastPaths, r.Method+" "+path)
	m.mu.Unlock()

	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		doc, ok := m.docs[path]
		m.mu.Unlock()
		if !ok {
			writeFSError(w, http.StatusNotFound, "NOT_FOUND", "document not found")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)

	case http.MethodPatch:
		callNum := int(m.patchCalls.Add(1))
		if m.patchHook != nil {
			if status := m.patchHook(callNum, path, r); status != 0 {
				writeFSError(w, status, "ABORTED", "injected conflict")
				return
			}
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeFSError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
			return
		}
		var incoming fsDocument
		if err := json.Unmarshal(body, &incoming); err != nil {
			writeFSError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
			return
		}

		q := r.URL.Query()
		m.mu.Lock()
		defer m.mu.Unlock()
		existing, exists := m.docs[path]

		if existsParam := q.Get("currentDocument.exists"); existsParam != "" {
			if existsParam == "false" && exists {
				writeFSError(w, http.StatusConflict, "ALREADY_EXISTS", "document already exists")
				return
			}
			if existsParam == "true" && !exists {
				writeFSError(w, http.StatusNotFound, "NOT_FOUND", "document does not exist")
				return
			}
		}
		if wantUpdate := q.Get("currentDocument.updateTime"); wantUpdate != "" {
			if !exists {
				writeFSError(w, http.StatusNotFound, "NOT_FOUND", "document does not exist")
				return
			}
			if existing.UpdateTime != wantUpdate {
				writeFSError(w, http.StatusPreconditionFailed, "FAILED_PRECONDITION", "updateTime mismatch")
				return
			}
		}

		m.version++
		updateTime := fmt.Sprintf("2026-11-29T08:51:%02dZ", m.version)
		saved := fsDocument{
			Name:       path,
			Fields:     incoming.Fields,
			UpdateTime: updateTime,
		}
		m.docs[path] = saved
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(saved)

	case http.MethodDelete:
		m.mu.Lock()
		defer m.mu.Unlock()
		_, exists := m.docs[path]
		if r.URL.Query().Get("currentDocument.exists") == "true" && !exists {
			writeFSError(w, http.StatusNotFound, "NOT_FOUND", "document not found")
			return
		}
		delete(m.docs, path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))

	default:
		writeFSError(w, http.StatusMethodNotAllowed, "UNIMPLEMENTED", "unsupported method")
	}
}

func writeFSError(w http.ResponseWriter, code int, status, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":    code,
			"status":  status,
			"message": msg,
		},
	})
}

func newTestHTTPClient(handler http.Handler) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if err := req.Context().Err(); err != nil {
				return nil, err
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			resp := rec.Result()
			resp.Request = req
			return resp, nil
		}),
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestFirestoreStore_ConfigValidation(t *testing.T) {
	if _, err := NewFirestoreStore(FirestoreConfig{}); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("NewFirestoreStore empty ProjectID = %v, want ErrInvalidInput", err)
	}

	t.Setenv("FIRESTORE_EMULATOR_HOST", "127.0.0.1:8085")
	s, err := NewFirestoreStore(FirestoreConfig{ProjectID: "demo-proj"})
	if err != nil {
		t.Fatalf("NewFirestoreStore with emulator: %v", err)
	}
	if s.baseURL != "http://127.0.0.1:8085" {
		t.Fatalf("baseURL = %q, want http://127.0.0.1:8085", s.baseURL)
	}
	if s.databaseID != "(default)" {
		t.Fatalf("databaseID = %q, want (default)", s.databaseID)
	}
	if s.tokenSource != nil {
		t.Fatalf("expected nil tokenSource when using FIRESTORE_EMULATOR_HOST")
	}
}

func TestFirestoreStore_CRUDOperationsAndPrefix(t *testing.T) {
	ctx := context.Background()
	mock := newMockFirestoreServer("secret-token")
	srv := httptest.NewUnstartedServer(mock)

	fixed := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	s, err := NewFirestoreStore(FirestoreConfig{
		ProjectID:        "my-proj",
		CollectionPrefix: "residency_",
		BaseURL:          "https://firestore.test",
		HTTPClient:       newTestHTTPClient(srv.Config.Handler),
		TokenSource: func(context.Context) (string, error) {
			return "secret-token", nil
		},
	})
	if err != nil {
		t.Fatalf("NewFirestoreStore: %v", err)
	}
	s.now = func() time.Time { return fixed }

	// 404 -> ErrNotFound.
	if _, err := s.GetUserBinding(ctx, "usr_1"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetUserBinding missing = %v, want ErrNotFound", err)
	}
	if _, err := s.UnbindUserRegion(ctx, "usr_1", "eu"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("UnbindUserRegion missing = %v, want ErrNotFound", err)
	}
	if _, err := s.GetDomainBinding(ctx, "book.example.com"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetDomainBinding missing = %v, want ErrNotFound", err)
	}
	if err := s.DeleteDomainBinding(ctx, "book.example.com"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("DeleteDomainBinding missing = %v, want ErrNotFound", err)
	}
	if _, err := s.GetLinkRedirect(ctx, "c1"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetLinkRedirect missing = %v, want ErrNotFound", err)
	}
	if err := s.DeleteLinkRedirect(ctx, "c1"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("DeleteLinkRedirect missing = %v, want ErrNotFound", err)
	}

	// UserBinding lifecycle including escaped docID with slash.
	ub, err := s.BindUserRegion(ctx, "usr/1", "eu", false)
	if err != nil {
		t.Fatalf("BindUserRegion first: %v", err)
	}
	if ub.UID != "usr/1" || ub.Primary != "eu" || !slices.Equal(ub.Regions, []string{"eu"}) {
		t.Fatalf("unexpected first UserBinding: %+v", ub)
	}

	ub, err = s.BindUserRegion(ctx, "usr/1", "us", true)
	if err != nil {
		t.Fatalf("BindUserRegion second: %v", err)
	}
	if ub.Primary != "us" || !slices.Equal(ub.Regions, []string{"eu", "us"}) {
		t.Fatalf("unexpected second UserBinding: %+v", ub)
	}

	gotUB, err := s.GetUserBinding(ctx, "usr/1")
	if err != nil {
		t.Fatalf("GetUserBinding: %v", err)
	}
	if gotUB.Primary != "us" || !slices.Equal(gotUB.Regions, []string{"eu", "us"}) || !gotUB.UpdatedAt.Equal(fixed) {
		t.Fatalf("unexpected GetUserBinding: %+v", gotUB)
	}

	ub, err = s.UnbindUserRegion(ctx, "usr/1", "us")
	if err != nil {
		t.Fatalf("UnbindUserRegion: %v", err)
	}
	if ub.Primary != "eu" || !slices.Equal(ub.Regions, []string{"eu"}) {
		t.Fatalf("unexpected UserBinding after unbind: %+v", ub)
	}

	// Unbind last region -> empty arrayValue decode check.
	ub, err = s.UnbindUserRegion(ctx, "usr/1", "eu")
	if err != nil {
		t.Fatalf("UnbindUserRegion last: %v", err)
	}
	if ub.Primary != "" || len(ub.Regions) != 0 {
		t.Fatalf("expected empty UserBinding, got %+v", ub)
	}
	gotEmpty, err := s.GetUserBinding(ctx, "usr/1")
	if err != nil {
		t.Fatalf("GetUserBinding empty: %v", err)
	}
	if gotEmpty.Primary != "" || len(gotEmpty.Regions) != 0 {
		t.Fatalf("expected empty GetUserBinding, got %+v", gotEmpty)
	}

	// DomainBinding CRUD.
	db, err := s.PutDomainBinding(ctx, "BOOK.example.com:443.", "EU")
	if err != nil {
		t.Fatalf("PutDomainBinding: %v", err)
	}
	if db.Host != "book.example.com" || db.Region != "eu" {
		t.Fatalf("unexpected PutDomainBinding: %+v", db)
	}
	gotDB, err := s.GetDomainBinding(ctx, "book.example.com")
	if err != nil {
		t.Fatalf("GetDomainBinding: %v", err)
	}
	if *gotDB != *db {
		t.Fatalf("GetDomainBinding = %+v, want %+v", gotDB, db)
	}
	if err := s.DeleteDomainBinding(ctx, "book.example.com"); err != nil {
		t.Fatalf("DeleteDomainBinding: %v", err)
	}
	if _, err := s.GetDomainBinding(ctx, "book.example.com"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetDomainBinding after delete = %v, want ErrNotFound", err)
	}

	// LinkRedirect CRUD.
	lr, err := s.PutLinkRedirect(ctx, "eu_xyz", "eu")
	if err != nil {
		t.Fatalf("PutLinkRedirect: %v", err)
	}
	if lr.Code != "eu_xyz" || lr.TargetRegion != "eu" {
		t.Fatalf("unexpected PutLinkRedirect: %+v", lr)
	}
	gotLR, err := s.GetLinkRedirect(ctx, "eu_xyz")
	if err != nil {
		t.Fatalf("GetLinkRedirect: %v", err)
	}
	if *gotLR != *lr {
		t.Fatalf("GetLinkRedirect = %+v, want %+v", gotLR, lr)
	}
	if err := s.DeleteLinkRedirect(ctx, "eu_xyz"); err != nil {
		t.Fatalf("DeleteLinkRedirect: %v", err)
	}
	if _, err := s.GetLinkRedirect(ctx, "eu_xyz"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetLinkRedirect after delete = %v, want ErrNotFound", err)
	}

	// Verify CollectionPrefix and url.PathEscape paths.
	mock.mu.Lock()
	paths := slices.Clone(mock.lastPaths)
	mock.mu.Unlock()
	if !slices.Contains(paths, "PATCH /v1/projects/my-proj/databases/(default)/documents/residency_user_bindings/usr%2F1") {
		t.Fatalf("expected prefixed escaped user_bindings path, got %v", paths)
	}
	if !slices.Contains(paths, "PATCH /v1/projects/my-proj/databases/(default)/documents/residency_domain_bindings/book.example.com") {
		t.Fatalf("expected prefixed domain_bindings path, got %v", paths)
	}
	if !slices.Contains(paths, "PATCH /v1/projects/my-proj/databases/(default)/documents/residency_link_redirects/eu_xyz") {
		t.Fatalf("expected prefixed link_redirects path, got %v", paths)
	}
}

func TestFirestoreStore_OptimisticConcurrencyRetry(t *testing.T) {
	ctx := context.Background()
	mock := newMockFirestoreServer("tok")
	srv := httptest.NewUnstartedServer(mock)

	s, err := NewFirestoreStore(FirestoreConfig{
		ProjectID:   "proj",
		BaseURL:     "https://firestore.test",
		HTTPClient:  newTestHTTPClient(srv.Config.Handler),
		TokenSource: func(context.Context) (string, error) { return "tok", nil },
	})
	if err != nil {
		t.Fatalf("NewFirestoreStore: %v", err)
	}

	// Seed initial user binding.
	if _, err := s.BindUserRegion(ctx, "usr_retry", "eu", true); err != nil {
		t.Fatalf("seed BindUserRegion: %v", err)
	}

	// Fail first 2 PATCH attempts with 412 Precondition Failed, succeed on 3rd.
	mock.patchCalls.Store(0)
	mock.patchHook = func(attempt int, _ string, _ *http.Request) int {
		if attempt <= 2 {
			return http.StatusPreconditionFailed
		}
		return 0
	}

	b, err := s.BindUserRegion(ctx, "usr_retry", "us", false)
	if err != nil {
		t.Fatalf("BindUserRegion after 412 retries failed: %v", err)
	}
	if !slices.Equal(b.Regions, []string{"eu", "us"}) || b.Primary != "eu" {
		t.Fatalf("unexpected UserBinding after retry: %+v", b)
	}
	if got := mock.patchCalls.Load(); got != 3 {
		t.Fatalf("patchCalls = %d, want 3", got)
	}

	// Exhaust all retries (>3 conflicts) with 409 Conflict -> returns error.
	mock.patchCalls.Store(0)
	mock.patchHook = func(_ int, _ string, _ *http.Request) int {
		return http.StatusConflict
	}
	if _, err := s.UnbindUserRegion(ctx, "usr_retry", "us"); err == nil {
		t.Fatalf("expected error after exhausting conflict retries, got nil")
	}
	if got := mock.patchCalls.Load(); got != 4 {
		t.Fatalf("patchCalls on exhausted retries = %d, want 4 (1 initial + 3 retries)", got)
	}
}

func TestFirestoreStore_MetadataTokenCaching(t *testing.T) {
	ctx := context.Background()
	var metaHits atomic.Int32
	metaHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		hit := metaHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"meta-tok-%d","expires_in":3600,"token_type":"Bearer"}`, hit)
	})

	mock := newMockFirestoreServer("meta-tok-1")
	router := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host == "metadata.test" {
			metaHandler.ServeHTTP(w, r)
			return
		}
		mock.ServeHTTP(w, r)
	})

	// Ensure FIRESTORE_EMULATOR_HOST is not set so default metadata token source is wired.
	t.Setenv("FIRESTORE_EMULATOR_HOST", "")

	s, err := NewFirestoreStore(FirestoreConfig{
		ProjectID:  "proj",
		BaseURL:    "https://firestore.test",
		HTTPClient: newTestHTTPClient(router),
	})
	if err != nil {
		t.Fatalf("NewFirestoreStore: %v", err)
	}
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	s.metadataURL = "http://metadata.test/computeMetadata/v1/instance/service-accounts/default/token"

	// First two requests share cached token ("meta-tok-1").
	if _, err := s.PutDomainBinding(ctx, "a.example.com", "eu"); err != nil {
		t.Fatalf("PutDomainBinding 1: %v", err)
	}
	if _, err := s.GetDomainBinding(ctx, "a.example.com"); err != nil {
		t.Fatalf("GetDomainBinding 2: %v", err)
	}
	if got := metaHits.Load(); got != 1 {
		t.Fatalf("metadata hits = %d, want 1 (cached)", got)
	}

	// Advance clock within 30s of expiry -> triggers refresh ("meta-tok-2").
	mock.mu.Lock()
	mock.requireToken = "meta-tok-2"
	mock.mu.Unlock()
	now = now.Add(3580 * time.Second)

	if _, err := s.GetDomainBinding(ctx, "a.example.com"); err != nil {
		t.Fatalf("GetDomainBinding after expiry: %v", err)
	}
	if got := metaHits.Load(); got != 2 {
		t.Fatalf("metadata hits after refresh = %d, want 2", got)
	}
}

func TestFirestoreStore_ValidationErrors(t *testing.T) {
	ctx := context.Background()
	s, err := NewFirestoreStore(FirestoreConfig{
		ProjectID:   "proj",
		BaseURL:     "http://127.0.0.1:1",
		TokenSource: func(context.Context) (string, error) { return "t", nil },
	})
	if err != nil {
		t.Fatalf("NewFirestoreStore: %v", err)
	}

	if _, err := s.GetUserBinding(ctx, ""); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("GetUserBinding empty = %v, want ErrInvalidInput", err)
	}
	if _, err := s.BindUserRegion(ctx, "u1", "BAD!", false); !errors.Is(err, residency.ErrInvalidRegion) {
		t.Fatalf("BindUserRegion bad region = %v, want ErrInvalidRegion", err)
	}
	if _, err := s.PutDomainBinding(ctx, "   ", "eu"); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("PutDomainBinding empty host = %v, want ErrInvalidInput", err)
	}
	if _, err := s.PutLinkRedirect(ctx, "c1", strings.Repeat("a", 33)); !errors.Is(err, residency.ErrInvalidRegion) {
		t.Fatalf("PutLinkRedirect long region = %v, want ErrInvalidRegion", err)
	}
}
