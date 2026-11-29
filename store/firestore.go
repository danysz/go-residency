package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/danysz/go-residency"
)

const (
	defaultFirestoreBaseURL     = "https://firestore.googleapis.com"
	defaultFirestoreDatabaseID  = "(default)"
	defaultMetadataTokenURL     = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
	firestoreMaxConflictRetries = 3
	maxFirestoreResponseBytes   = 1 << 20

	colUserBindings   = "user_bindings"
	colDomainBindings = "domain_bindings"
	colLinkRedirects  = "link_redirects"
)

var _ Store = (*FirestoreStore)(nil)

// FirestoreConfig configures a FirestoreStore backed by the Cloud Firestore
// REST API v1.
type FirestoreConfig struct {
	// ProjectID is the GCP project ID (required).
	ProjectID string

	// DatabaseID is the Firestore database ID. Defaults to "(default)".
	DatabaseID string

	// CollectionPrefix is an optional prefix prepended to collection names
	// (for example, "residency_").
	CollectionPrefix string

	// BaseURL overrides the Firestore API base URL. If empty, FIRESTORE_EMULATOR_HOST
	// is checked ("http://" + host), otherwise https://firestore.googleapis.com is used.
	BaseURL string

	// HTTPClient is used for Firestore and metadata server requests.
	// Defaults to &http.Client{Timeout: 10 * time.Second}.
	HTTPClient *http.Client

	// TokenSource provides an OAuth2 bearer token for Firestore requests.
	// If nil and not using FIRESTORE_EMULATOR_HOST, tokens are fetched and cached
	// from the GCP Compute metadata server.
	TokenSource func(ctx context.Context) (string, error)
}

// FirestoreStore implements Store using the Cloud Firestore Native REST API v1.
type FirestoreStore struct {
	projectID        string
	databaseID       string
	collectionPrefix string
	baseURL          string
	httpClient       *http.Client
	tokenSource      func(ctx context.Context) (string, error)
	now              func() time.Time

	metadataURL string
	tokenMu     sync.Mutex
	cachedToken string
	tokenExpiry time.Time
}

// NewFirestoreStore creates a FirestoreStore from cfg.
func NewFirestoreStore(cfg FirestoreConfig) (*FirestoreStore, error) {
	projectID := strings.TrimSpace(cfg.ProjectID)
	if projectID == "" {
		return nil, fmt.Errorf("%w: firestore ProjectID must not be empty", residency.ErrInvalidInput)
	}

	databaseID := strings.TrimSpace(cfg.DatabaseID)
	if databaseID == "" {
		databaseID = defaultFirestoreDatabaseID
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}

	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	usingEmulator := false
	if baseURL == "" {
		if emuHost := strings.TrimSpace(os.Getenv("FIRESTORE_EMULATOR_HOST")); emuHost != "" {
			usingEmulator = true
			emuHost = strings.TrimRight(emuHost, "/")
			if strings.HasPrefix(emuHost, "http://") || strings.HasPrefix(emuHost, "https://") {
				baseURL = emuHost
			} else {
				baseURL = "http://" + emuHost
			}
		} else {
			baseURL = defaultFirestoreBaseURL
		}
	}

	s := &FirestoreStore{
		projectID:        projectID,
		databaseID:       databaseID,
		collectionPrefix: cfg.CollectionPrefix,
		baseURL:          baseURL,
		httpClient:       httpClient,
		tokenSource:      cfg.TokenSource,
		now:              time.Now,
		metadataURL:      defaultMetadataTokenURL,
	}

	if s.tokenSource == nil && !usingEmulator {
		s.tokenSource = s.metadataToken
	}

	return s, nil
}

// GetUserBinding returns the user residency binding for uid, or residency.ErrNotFound.
func (s *FirestoreStore) GetUserBinding(ctx context.Context, uid string) (*residency.UserBinding, error) {
	normUID, err := ValidateID(uid, "uid")
	if err != nil {
		return nil, err
	}
	doc, err := s.getDocument(ctx, colUserBindings, normUID)
	if err != nil {
		return nil, err
	}
	return decodeUserBinding(normUID, doc)
}

// BindUserRegion idempotently binds region to uid using optimistic concurrency
// and returns the updated binding.
func (s *FirestoreStore) BindUserRegion(ctx context.Context, uid, region string, setPrimary bool) (*residency.UserBinding, error) {
	normUID, err := ValidateID(uid, "uid")
	if err != nil {
		return nil, err
	}
	normRegion, err := ValidateRegion(region)
	if err != nil {
		return nil, err
	}

	for attempt := 0; attempt <= firestoreMaxConflictRetries; attempt++ {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}

		doc, err := s.getDocument(ctx, colUserBindings, normUID)
		var existing *residency.UserBinding
		var precondition string
		if err != nil {
			if !errors.Is(err, residency.ErrNotFound) {
				return nil, err
			}
			precondition = "currentDocument.exists=false"
		} else {
			existing, err = decodeUserBinding(normUID, doc)
			if err != nil {
				return nil, err
			}
			if doc.UpdateTime != "" {
				precondition = "currentDocument.updateTime=" + url.QueryEscape(doc.UpdateTime)
			} else {
				precondition = "currentDocument.exists=true"
			}
		}

		updated := applyBindUserRegion(existing, normUID, normRegion, setPrimary, s.now())
		if err := s.patchDocument(ctx, colUserBindings, normUID, encodeUserBinding(updated), precondition); err != nil {
			if isFirestoreConflict(err) && attempt < firestoreMaxConflictRetries {
				continue
			}
			return nil, err
		}
		return cloneUserBinding(updated), nil
	}

	return nil, fmt.Errorf("firestore: failed to bind user region after retries")
}

// UnbindUserRegion removes region from uid's binding using optimistic concurrency
// and returns the updated binding. It returns residency.ErrNotFound if uid does not exist.
func (s *FirestoreStore) UnbindUserRegion(ctx context.Context, uid, region string) (*residency.UserBinding, error) {
	normUID, err := ValidateID(uid, "uid")
	if err != nil {
		return nil, err
	}
	normRegion, err := ValidateRegion(region)
	if err != nil {
		return nil, err
	}

	for attempt := 0; attempt <= firestoreMaxConflictRetries; attempt++ {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}

		doc, err := s.getDocument(ctx, colUserBindings, normUID)
		if err != nil {
			return nil, err
		}
		existing, err := decodeUserBinding(normUID, doc)
		if err != nil {
			return nil, err
		}

		precondition := "currentDocument.exists=true"
		if doc.UpdateTime != "" {
			precondition = "currentDocument.updateTime=" + url.QueryEscape(doc.UpdateTime)
		}

		updated := applyUnbindUserRegion(existing, normRegion, s.now())
		if err := s.patchDocument(ctx, colUserBindings, normUID, encodeUserBinding(updated), precondition); err != nil {
			if isFirestoreConflict(err) && attempt < firestoreMaxConflictRetries {
				continue
			}
			return nil, err
		}
		return cloneUserBinding(updated), nil
	}

	return nil, fmt.Errorf("firestore: failed to unbind user region after retries")
}

// GetDomainBinding returns the domain binding for host, or residency.ErrNotFound.
func (s *FirestoreStore) GetDomainBinding(ctx context.Context, host string) (*residency.DomainBinding, error) {
	normHost, err := ValidateHost(host)
	if err != nil {
		return nil, err
	}
	doc, err := s.getDocument(ctx, colDomainBindings, normHost)
	if err != nil {
		return nil, err
	}
	return decodeDomainBinding(normHost, doc)
}

// PutDomainBinding creates or replaces the domain binding for host.
func (s *FirestoreStore) PutDomainBinding(ctx context.Context, host, region string) (*residency.DomainBinding, error) {
	normHost, err := ValidateHost(host)
	if err != nil {
		return nil, err
	}
	normRegion, err := ValidateRegion(region)
	if err != nil {
		return nil, err
	}

	b := &residency.DomainBinding{
		Host:      normHost,
		Region:    normRegion,
		UpdatedAt: s.now().UTC(),
	}
	if err := s.patchDocument(ctx, colDomainBindings, normHost, encodeDomainBinding(b), ""); err != nil {
		return nil, err
	}
	return cloneDomainBinding(b), nil
}

// DeleteDomainBinding deletes the domain binding for host, returning
// residency.ErrNotFound if no binding exists.
func (s *FirestoreStore) DeleteDomainBinding(ctx context.Context, host string) error {
	normHost, err := ValidateHost(host)
	if err != nil {
		return err
	}
	return s.deleteDocument(ctx, colDomainBindings, normHost)
}

// GetLinkRedirect returns the link redirect for code, or residency.ErrNotFound.
func (s *FirestoreStore) GetLinkRedirect(ctx context.Context, code string) (*residency.LinkRedirect, error) {
	normCode, err := ValidateID(code, "code")
	if err != nil {
		return nil, err
	}
	doc, err := s.getDocument(ctx, colLinkRedirects, normCode)
	if err != nil {
		return nil, err
	}
	return decodeLinkRedirect(normCode, doc)
}

// PutLinkRedirect creates or replaces the link redirect for code.
func (s *FirestoreStore) PutLinkRedirect(ctx context.Context, code, targetRegion string) (*residency.LinkRedirect, error) {
	normCode, err := ValidateID(code, "code")
	if err != nil {
		return nil, err
	}
	normRegion, err := ValidateRegion(targetRegion)
	if err != nil {
		return nil, err
	}

	r := &residency.LinkRedirect{
		Code:         normCode,
		TargetRegion: normRegion,
		UpdatedAt:    s.now().UTC(),
	}
	if err := s.patchDocument(ctx, colLinkRedirects, normCode, encodeLinkRedirect(r), ""); err != nil {
		return nil, err
	}
	return cloneLinkRedirect(r), nil
}

// DeleteLinkRedirect deletes the link redirect for code, returning
// residency.ErrNotFound if no redirect exists.
func (s *FirestoreStore) DeleteLinkRedirect(ctx context.Context, code string) error {
	normCode, err := ValidateID(code, "code")
	if err != nil {
		return err
	}
	return s.deleteDocument(ctx, colLinkRedirects, normCode)
}

func (s *FirestoreStore) docURL(collection, docID, rawQuery string) string {
	dbSegment := s.databaseID
	if dbSegment != defaultFirestoreDatabaseID {
		dbSegment = url.PathEscape(dbSegment)
	}
	u := fmt.Sprintf(
		"%s/v1/projects/%s/databases/%s/documents/%s/%s",
		s.baseURL,
		url.PathEscape(s.projectID),
		dbSegment,
		url.PathEscape(s.collectionPrefix+collection),
		url.PathEscape(docID),
	)
	if rawQuery != "" {
		u += "?" + rawQuery
	}
	return u
}

func (s *FirestoreStore) getDocument(ctx context.Context, collection, docID string) (*fsDocument, error) {
	body, err := s.doRequest(ctx, http.MethodGet, s.docURL(collection, docID, ""), nil)
	if err != nil {
		return nil, err
	}
	var doc fsDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("firestore: decode document: %w", err)
	}
	return &doc, nil
}

func (s *FirestoreStore) patchDocument(ctx context.Context, collection, docID string, fields map[string]fsValue, rawQuery string) error {
	payload := fsDocument{Fields: fields}
	_, err := s.doRequest(ctx, http.MethodPatch, s.docURL(collection, docID, rawQuery), payload)
	return err
}

func (s *FirestoreStore) deleteDocument(ctx context.Context, collection, docID string) error {
	_, err := s.doRequest(ctx, http.MethodDelete, s.docURL(collection, docID, "currentDocument.exists=true"), nil)
	return err
}

func (s *FirestoreStore) doRequest(ctx context.Context, method, targetURL string, payload any) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("firestore: marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("firestore: build request: %w", err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if s.tokenSource != nil {
		tok, err := s.tokenSource(ctx)
		if err != nil {
			return nil, fmt.Errorf("firestore: acquire auth token: %w", err)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("firestore: %s request failed: %w", method, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxFirestoreResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("firestore: read response: %w", err)
	}

	if resp.StatusCode == http.StatusNotFound {
		return nil, residency.ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseFirestoreHTTPError(resp.StatusCode, respBody)
	}
	return respBody, nil
}

func (s *FirestoreStore) metadataToken(ctx context.Context) (string, error) {
	s.tokenMu.Lock()
	defer s.tokenMu.Unlock()

	now := s.now()
	if s.cachedToken != "" && now.Add(30*time.Second).Before(s.tokenExpiry) {
		return s.cachedToken, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.metadataURL, nil)
	if err != nil {
		return "", fmt.Errorf("build metadata request: %w", err)
	}
	req.Header.Set("Metadata-Flavor", "Google")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("metadata server request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFirestoreResponseBytes))
	if err != nil {
		return "", fmt.Errorf("read metadata response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("metadata server returned status %d", resp.StatusCode)
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", fmt.Errorf("decode metadata token: %w", err)
	}
	if tokenResp.AccessToken == "" {
		return "", fmt.Errorf("metadata server returned empty access_token")
	}

	s.cachedToken = tokenResp.AccessToken
	if tokenResp.ExpiresIn > 0 {
		s.tokenExpiry = now.Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
	} else {
		s.tokenExpiry = now
	}
	return s.cachedToken, nil
}

type firestoreHTTPError struct {
	StatusCode int
	Status     string
	Message    string
}

func (e *firestoreHTTPError) Error() string {
	if e.Status != "" && e.Message != "" {
		return fmt.Sprintf("firestore: http %d (%s): %s", e.StatusCode, e.Status, e.Message)
	}
	if e.Message != "" {
		return fmt.Sprintf("firestore: http %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("firestore: http %d", e.StatusCode)
}

func isFirestoreConflict(err error) bool {
	var httpErr *firestoreHTTPError
	if !errors.As(err, &httpErr) {
		return false
	}
	return httpErr.StatusCode == http.StatusConflict || httpErr.StatusCode == http.StatusPreconditionFailed
}

func parseFirestoreHTTPError(statusCode int, body []byte) error {
	var envelope struct {
		Error struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &envelope)
	return &firestoreHTTPError{
		StatusCode: statusCode,
		Status:     envelope.Error.Status,
		Message:    envelope.Error.Message,
	}
}

type fsDocument struct {
	Name       string             `json:"name,omitempty"`
	Fields     map[string]fsValue `json:"fields,omitempty"`
	CreateTime string             `json:"createTime,omitempty"`
	UpdateTime string             `json:"updateTime,omitempty"`
}

type fsValue struct {
	StringValue    *string       `json:"stringValue,omitempty"`
	ArrayValue     *fsArrayValue `json:"arrayValue,omitempty"`
	TimestampValue *string       `json:"timestampValue,omitempty"`
}

type fsArrayValue struct {
	Values []fsValue `json:"values,omitempty"`
}

func fsString(s string) fsValue {
	return fsValue{StringValue: &s}
}

func fsTimestamp(t time.Time) fsValue {
	formatted := t.UTC().Format(time.RFC3339Nano)
	return fsValue{TimestampValue: &formatted}
}

func fsStringArray(items []string) fsValue {
	vals := make([]fsValue, len(items))
	for i, item := range items {
		vals[i] = fsString(item)
	}
	return fsValue{ArrayValue: &fsArrayValue{Values: vals}}
}

func decodeFSString(fields map[string]fsValue, key string) string {
	v, ok := fields[key]
	if !ok || v.StringValue == nil {
		return ""
	}
	return *v.StringValue
}

func decodeFSStringArray(fields map[string]fsValue, key string) []string {
	v, ok := fields[key]
	if !ok || v.ArrayValue == nil {
		return []string{}
	}
	out := make([]string, 0, len(v.ArrayValue.Values))
	for _, elem := range v.ArrayValue.Values {
		if elem.StringValue != nil {
			out = append(out, *elem.StringValue)
		}
	}
	return out
}

func decodeFSTimestamp(fields map[string]fsValue, key string) (time.Time, error) {
	v, ok := fields[key]
	if !ok || v.TimestampValue == nil || *v.TimestampValue == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, *v.TimestampValue)
	if err != nil {
		return time.Time{}, fmt.Errorf("firestore: invalid %s timestamp: %w", key, err)
	}
	return t.UTC(), nil
}

func encodeUserBinding(b *residency.UserBinding) map[string]fsValue {
	return map[string]fsValue{
		"uid":       fsString(b.UID),
		"regions":   fsStringArray(b.Regions),
		"primary":   fsString(b.Primary),
		"updatedAt": fsTimestamp(b.UpdatedAt),
	}
}

func decodeUserBinding(fallbackUID string, doc *fsDocument) (*residency.UserBinding, error) {
	updatedAt, err := decodeFSTimestamp(doc.Fields, "updatedAt")
	if err != nil {
		return nil, err
	}
	uid := decodeFSString(doc.Fields, "uid")
	if uid == "" {
		uid = fallbackUID
	}
	return &residency.UserBinding{
		UID:       uid,
		Regions:   decodeFSStringArray(doc.Fields, "regions"),
		Primary:   decodeFSString(doc.Fields, "primary"),
		UpdatedAt: updatedAt,
	}, nil
}

func encodeDomainBinding(b *residency.DomainBinding) map[string]fsValue {
	return map[string]fsValue{
		"host":      fsString(b.Host),
		"region":    fsString(b.Region),
		"updatedAt": fsTimestamp(b.UpdatedAt),
	}
}

func decodeDomainBinding(fallbackHost string, doc *fsDocument) (*residency.DomainBinding, error) {
	updatedAt, err := decodeFSTimestamp(doc.Fields, "updatedAt")
	if err != nil {
		return nil, err
	}
	host := decodeFSString(doc.Fields, "host")
	if host == "" {
		host = fallbackHost
	}
	return &residency.DomainBinding{
		Host:      host,
		Region:    decodeFSString(doc.Fields, "region"),
		UpdatedAt: updatedAt,
	}, nil
}

func encodeLinkRedirect(r *residency.LinkRedirect) map[string]fsValue {
	return map[string]fsValue{
		"code":         fsString(r.Code),
		"targetRegion": fsString(r.TargetRegion),
		"updatedAt":    fsTimestamp(r.UpdatedAt),
	}
}

func decodeLinkRedirect(fallbackCode string, doc *fsDocument) (*residency.LinkRedirect, error) {
	updatedAt, err := decodeFSTimestamp(doc.Fields, "updatedAt")
	if err != nil {
		return nil, err
	}
	code := decodeFSString(doc.Fields, "code")
	if code == "" {
		code = fallbackCode
	}
	return &residency.LinkRedirect{
		Code:         code,
		TargetRegion: decodeFSString(doc.Fields, "targetRegion"),
		UpdatedAt:    updatedAt,
	}, nil
}
