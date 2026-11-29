package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/danysz/go-residency"
)

var _ Store = (*PostgresStore)(nil)

var postgresMigrations = []string{
	`CREATE TABLE IF NOT EXISTS residency_user_bindings (
		uid TEXT PRIMARY KEY,
		regions TEXT NOT NULL,
		primary_region TEXT NOT NULL,
		updated_at TIMESTAMPTZ NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS residency_domain_bindings (
		host TEXT PRIMARY KEY,
		region TEXT NOT NULL,
		updated_at TIMESTAMPTZ NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS residency_link_redirects (
		code TEXT PRIMARY KEY,
		target_region TEXT NOT NULL,
		updated_at TIMESTAMPTZ NOT NULL
	)`,
}

// PostgresStore implements Store using a PostgreSQL-compatible *sql.DB.
type PostgresStore struct {
	db  *sql.DB
	now func() time.Time
}

// NewPostgresStore creates a PostgresStore backed by db.
// It returns residency.ErrInvalidInput if db is nil.
func NewPostgresStore(db *sql.DB) (*PostgresStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: postgres db must not be nil", residency.ErrInvalidInput)
	}
	return &PostgresStore{
		db:  db,
		now: time.Now,
	}, nil
}

// Migrate creates the required residency tables if they do not already exist.
func (s *PostgresStore) Migrate(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	for _, stmt := range postgresMigrations {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("postgres: migrate: %w", err)
		}
	}
	return nil
}

// GetUserBinding returns the user residency binding for uid, or residency.ErrNotFound.
func (s *PostgresStore) GetUserBinding(ctx context.Context, uid string) (*residency.UserBinding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	normUID, err := ValidateID(uid, "uid")
	if err != nil {
		return nil, err
	}

	var regionsJSON string
	var primary string
	var updatedAt time.Time
	err = s.db.QueryRowContext(
		ctx,
		`SELECT regions, primary_region, updated_at FROM residency_user_bindings WHERE uid = $1`,
		normUID,
	).Scan(&regionsJSON, &primary, &updatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, residency.ErrNotFound
		}
		return nil, fmt.Errorf("postgres: get user binding: %w", err)
	}

	regions, err := decodeRegionsJSON(regionsJSON)
	if err != nil {
		return nil, err
	}
	return &residency.UserBinding{
		UID:       normUID,
		Regions:   regions,
		Primary:   primary,
		UpdatedAt: updatedAt.UTC(),
	}, nil
}

// BindUserRegion idempotently binds region to uid inside a transaction and returns
// the updated binding.
func (s *PostgresStore) BindUserRegion(ctx context.Context, uid, region string, setPrimary bool) (*residency.UserBinding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	normUID, err := ValidateID(uid, "uid")
	if err != nil {
		return nil, err
	}
	normRegion, err := ValidateRegion(region)
	if err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("postgres: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var existing *residency.UserBinding
	var regionsJSON string
	var primary string
	var updatedAt time.Time
	err = tx.QueryRowContext(
		ctx,
		`SELECT regions, primary_region, updated_at FROM residency_user_bindings WHERE uid = $1 FOR UPDATE`,
		normUID,
	).Scan(&regionsJSON, &primary, &updatedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("postgres: select user binding for update: %w", err)
	}
	isNew := errors.Is(err, sql.ErrNoRows)
	if !isNew {
		regions, err := decodeRegionsJSON(regionsJSON)
		if err != nil {
			return nil, err
		}
		existing = &residency.UserBinding{
			UID:       normUID,
			Regions:   regions,
			Primary:   primary,
			UpdatedAt: updatedAt.UTC(),
		}
	}

	updated := applyBindUserRegion(existing, normUID, normRegion, setPrimary, s.now())
	encodedRegions, err := encodeRegionsJSON(updated.Regions)
	if err != nil {
		return nil, err
	}

	if isNew {
		_, err = tx.ExecContext(
			ctx,
			`INSERT INTO residency_user_bindings (uid, regions, primary_region, updated_at) VALUES ($1, $2, $3, $4)`,
			updated.UID, encodedRegions, updated.Primary, updated.UpdatedAt,
		)
	} else {
		_, err = tx.ExecContext(
			ctx,
			`UPDATE residency_user_bindings SET regions = $2, primary_region = $3, updated_at = $4 WHERE uid = $1`,
			updated.UID, encodedRegions, updated.Primary, updated.UpdatedAt,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("postgres: save user binding: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("postgres: commit user binding: %w", err)
	}
	return cloneUserBinding(updated), nil
}

// UnbindUserRegion removes region from uid's binding inside a transaction and
// returns the updated binding. It returns residency.ErrNotFound if uid does not exist.
func (s *PostgresStore) UnbindUserRegion(ctx context.Context, uid, region string) (*residency.UserBinding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	normUID, err := ValidateID(uid, "uid")
	if err != nil {
		return nil, err
	}
	normRegion, err := ValidateRegion(region)
	if err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("postgres: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var regionsJSON string
	var primary string
	var updatedAt time.Time
	err = tx.QueryRowContext(
		ctx,
		`SELECT regions, primary_region, updated_at FROM residency_user_bindings WHERE uid = $1 FOR UPDATE`,
		normUID,
	).Scan(&regionsJSON, &primary, &updatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, residency.ErrNotFound
		}
		return nil, fmt.Errorf("postgres: select user binding for update: %w", err)
	}

	regions, err := decodeRegionsJSON(regionsJSON)
	if err != nil {
		return nil, err
	}
	existing := &residency.UserBinding{
		UID:       normUID,
		Regions:   regions,
		Primary:   primary,
		UpdatedAt: updatedAt.UTC(),
	}

	updated := applyUnbindUserRegion(existing, normRegion, s.now())
	encodedRegions, err := encodeRegionsJSON(updated.Regions)
	if err != nil {
		return nil, err
	}

	if _, err := tx.ExecContext(
		ctx,
		`UPDATE residency_user_bindings SET regions = $2, primary_region = $3, updated_at = $4 WHERE uid = $1`,
		updated.UID, encodedRegions, updated.Primary, updated.UpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("postgres: update user binding: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("postgres: commit user binding: %w", err)
	}
	return cloneUserBinding(updated), nil
}

// GetDomainBinding returns the domain binding for host, or residency.ErrNotFound.
func (s *PostgresStore) GetDomainBinding(ctx context.Context, host string) (*residency.DomainBinding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	normHost, err := ValidateHost(host)
	if err != nil {
		return nil, err
	}

	var region string
	var updatedAt time.Time
	err = s.db.QueryRowContext(
		ctx,
		`SELECT region, updated_at FROM residency_domain_bindings WHERE host = $1`,
		normHost,
	).Scan(&region, &updatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, residency.ErrNotFound
		}
		return nil, fmt.Errorf("postgres: get domain binding: %w", err)
	}
	return &residency.DomainBinding{
		Host:      normHost,
		Region:    region,
		UpdatedAt: updatedAt.UTC(),
	}, nil
}

// PutDomainBinding creates or replaces the domain binding for host.
func (s *PostgresStore) PutDomainBinding(ctx context.Context, host, region string) (*residency.DomainBinding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	normHost, err := ValidateHost(host)
	if err != nil {
		return nil, err
	}
	normRegion, err := ValidateRegion(region)
	if err != nil {
		return nil, err
	}

	now := s.now().UTC()
	_, err = s.db.ExecContext(
		ctx,
		`INSERT INTO residency_domain_bindings (host, region, updated_at) VALUES ($1, $2, $3)
		 ON CONFLICT (host) DO UPDATE SET region = EXCLUDED.region, updated_at = EXCLUDED.updated_at`,
		normHost, normRegion, now,
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: put domain binding: %w", err)
	}
	return &residency.DomainBinding{
		Host:      normHost,
		Region:    normRegion,
		UpdatedAt: now,
	}, nil
}

// DeleteDomainBinding deletes the domain binding for host, returning
// residency.ErrNotFound if no binding exists.
func (s *PostgresStore) DeleteDomainBinding(ctx context.Context, host string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	normHost, err := ValidateHost(host)
	if err != nil {
		return err
	}

	res, err := s.db.ExecContext(
		ctx,
		`DELETE FROM residency_domain_bindings WHERE host = $1`,
		normHost,
	)
	if err != nil {
		return fmt.Errorf("postgres: delete domain binding: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("postgres: delete domain binding rows affected: %w", err)
	}
	if rows == 0 {
		return residency.ErrNotFound
	}
	return nil
}

// GetLinkRedirect returns the link redirect for code, or residency.ErrNotFound.
func (s *PostgresStore) GetLinkRedirect(ctx context.Context, code string) (*residency.LinkRedirect, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	normCode, err := ValidateID(code, "code")
	if err != nil {
		return nil, err
	}

	var targetRegion string
	var updatedAt time.Time
	err = s.db.QueryRowContext(
		ctx,
		`SELECT target_region, updated_at FROM residency_link_redirects WHERE code = $1`,
		normCode,
	).Scan(&targetRegion, &updatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, residency.ErrNotFound
		}
		return nil, fmt.Errorf("postgres: get link redirect: %w", err)
	}
	return &residency.LinkRedirect{
		Code:         normCode,
		TargetRegion: targetRegion,
		UpdatedAt:    updatedAt.UTC(),
	}, nil
}

// PutLinkRedirect creates or replaces the link redirect for code.
func (s *PostgresStore) PutLinkRedirect(ctx context.Context, code, targetRegion string) (*residency.LinkRedirect, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	normCode, err := ValidateID(code, "code")
	if err != nil {
		return nil, err
	}
	normRegion, err := ValidateRegion(targetRegion)
	if err != nil {
		return nil, err
	}

	now := s.now().UTC()
	_, err = s.db.ExecContext(
		ctx,
		`INSERT INTO residency_link_redirects (code, target_region, updated_at) VALUES ($1, $2, $3)
		 ON CONFLICT (code) DO UPDATE SET target_region = EXCLUDED.target_region, updated_at = EXCLUDED.updated_at`,
		normCode, normRegion, now,
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: put link redirect: %w", err)
	}
	return &residency.LinkRedirect{
		Code:         normCode,
		TargetRegion: normRegion,
		UpdatedAt:    now,
	}, nil
}

// DeleteLinkRedirect deletes the link redirect for code, returning
// residency.ErrNotFound if no redirect exists.
func (s *PostgresStore) DeleteLinkRedirect(ctx context.Context, code string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	normCode, err := ValidateID(code, "code")
	if err != nil {
		return err
	}

	res, err := s.db.ExecContext(
		ctx,
		`DELETE FROM residency_link_redirects WHERE code = $1`,
		normCode,
	)
	if err != nil {
		return fmt.Errorf("postgres: delete link redirect: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("postgres: delete link redirect rows affected: %w", err)
	}
	if rows == 0 {
		return residency.ErrNotFound
	}
	return nil
}

func encodeRegionsJSON(regions []string) (string, error) {
	if regions == nil {
		regions = []string{}
	}
	b, err := json.Marshal(regions)
	if err != nil {
		return "", fmt.Errorf("postgres: marshal regions: %w", err)
	}
	return string(b), nil
}

func decodeRegionsJSON(raw string) ([]string, error) {
	if raw == "" {
		return []string{}, nil
	}
	var regions []string
	if err := json.Unmarshal([]byte(raw), &regions); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal regions: %w", err)
	}
	if regions == nil {
		regions = []string{}
	}
	return regions, nil
}
