package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/danysz/go-residency"
)

const fakePGDriverName = "fake_postgres_residency_test"

func init() {
	sql.Register(fakePGDriverName, &fakePGDriver{
		dbs: make(map[string]*fakePGInstance),
	})
}

type fakePGUserRow struct {
	uid       string
	regions   string
	primary   string
	updatedAt time.Time
}

type fakePGDomainRow struct {
	host      string
	region    string
	updatedAt time.Time
}

type fakePGLinkRow struct {
	code         string
	targetRegion string
	updatedAt    time.Time
}

type fakePGState struct {
	tables  map[string]bool
	users   map[string]fakePGUserRow
	domains map[string]fakePGDomainRow
	links   map[string]fakePGLinkRow
}

func newFakePGState() *fakePGState {
	return &fakePGState{
		tables:  make(map[string]bool),
		users:   make(map[string]fakePGUserRow),
		domains: make(map[string]fakePGDomainRow),
		links:   make(map[string]fakePGLinkRow),
	}
}

func (s *fakePGState) clone() *fakePGState {
	return &fakePGState{
		tables:  maps.Clone(s.tables),
		users:   maps.Clone(s.users),
		domains: maps.Clone(s.domains),
		links:   maps.Clone(s.links),
	}
}

type fakePGInstance struct {
	txMu   sync.Mutex
	dataMu sync.Mutex
	state  *fakePGState
}

func newFakePGInstance() *fakePGInstance {
	return &fakePGInstance{state: newFakePGState()}
}

type fakePGDriver struct {
	mu  sync.Mutex
	dbs map[string]*fakePGInstance
}

func (d *fakePGDriver) Open(name string) (driver.Conn, error) {
	d.mu.Lock()
	inst, ok := d.dbs[name]
	if !ok {
		inst = newFakePGInstance()
		d.dbs[name] = inst
	}
	d.mu.Unlock()
	return &fakePGConn{inst: inst}, nil
}

type fakePGConn struct {
	inst *fakePGInstance
	tx   *fakePGTx
}

func (c *fakePGConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("fake_postgres: Prepare not implemented")
}

func (c *fakePGConn) Close() error {
	if c.tx != nil {
		_ = c.tx.Rollback()
	}
	return nil
}

func (c *fakePGConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *fakePGConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.inst.txMu.Lock()
	c.inst.dataMu.Lock()
	snapshot := c.inst.state.clone()
	c.inst.dataMu.Unlock()

	tx := &fakePGTx{
		conn:  c,
		state: snapshot,
	}
	c.tx = tx
	return tx, nil
}

func (c *fakePGConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.tx != nil {
		return execFakePG(c.tx.state, query, args)
	}
	c.inst.dataMu.Lock()
	defer c.inst.dataMu.Unlock()
	return execFakePG(c.inst.state, query, args)
}

func (c *fakePGConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.tx != nil {
		return queryFakePG(c.tx.state, query, args)
	}
	c.inst.dataMu.Lock()
	defer c.inst.dataMu.Unlock()
	return queryFakePG(c.inst.state, query, args)
}

type fakePGTx struct {
	conn  *fakePGConn
	state *fakePGState
	done  bool
}

func (tx *fakePGTx) Commit() error {
	if tx.done {
		return nil
	}
	tx.done = true
	tx.conn.inst.dataMu.Lock()
	tx.conn.inst.state = tx.state
	tx.conn.inst.dataMu.Unlock()
	tx.conn.tx = nil
	tx.conn.inst.txMu.Unlock()
	return nil
}

func (tx *fakePGTx) Rollback() error {
	if tx.done {
		return nil
	}
	tx.done = true
	tx.conn.tx = nil
	tx.conn.inst.txMu.Unlock()
	return nil
}

type fakePGRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *fakePGRows) Columns() []string { return r.cols }
func (r *fakePGRows) Close() error      { return nil }
func (r *fakePGRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func execFakePG(st *fakePGState, query string, args []driver.NamedValue) (driver.Result, error) {
	q := strings.Join(strings.Fields(query), " ")

	switch {
	case strings.HasPrefix(q, "CREATE TABLE IF NOT EXISTS residency_user_bindings"):
		st.tables["residency_user_bindings"] = true
		return driver.RowsAffected(0), nil
	case strings.HasPrefix(q, "CREATE TABLE IF NOT EXISTS residency_domain_bindings"):
		st.tables["residency_domain_bindings"] = true
		return driver.RowsAffected(0), nil
	case strings.HasPrefix(q, "CREATE TABLE IF NOT EXISTS residency_link_redirects"):
		st.tables["residency_link_redirects"] = true
		return driver.RowsAffected(0), nil

	case strings.HasPrefix(q, "INSERT INTO residency_user_bindings"):
		if !st.tables["residency_user_bindings"] {
			return nil, errors.New("table residency_user_bindings does not exist")
		}
		uid := args[0].Value.(string)
		if _, exists := st.users[uid]; exists {
			return nil, errors.New("duplicate key residency_user_bindings")
		}
		st.users[uid] = fakePGUserRow{
			uid:       uid,
			regions:   args[1].Value.(string),
			primary:   args[2].Value.(string),
			updatedAt: args[3].Value.(time.Time),
		}
		return driver.RowsAffected(1), nil

	case strings.HasPrefix(q, "UPDATE residency_user_bindings"):
		if !st.tables["residency_user_bindings"] {
			return nil, errors.New("table residency_user_bindings does not exist")
		}
		uid := args[0].Value.(string)
		if _, exists := st.users[uid]; !exists {
			return driver.RowsAffected(0), nil
		}
		st.users[uid] = fakePGUserRow{
			uid:       uid,
			regions:   args[1].Value.(string),
			primary:   args[2].Value.(string),
			updatedAt: args[3].Value.(time.Time),
		}
		return driver.RowsAffected(1), nil

	case strings.HasPrefix(q, "INSERT INTO residency_domain_bindings"):
		if !st.tables["residency_domain_bindings"] {
			return nil, errors.New("table residency_domain_bindings does not exist")
		}
		host := args[0].Value.(string)
		st.domains[host] = fakePGDomainRow{
			host:      host,
			region:    args[1].Value.(string),
			updatedAt: args[2].Value.(time.Time),
		}
		return driver.RowsAffected(1), nil

	case strings.HasPrefix(q, "DELETE FROM residency_domain_bindings"):
		if !st.tables["residency_domain_bindings"] {
			return nil, errors.New("table residency_domain_bindings does not exist")
		}
		host := args[0].Value.(string)
		if _, exists := st.domains[host]; !exists {
			return driver.RowsAffected(0), nil
		}
		delete(st.domains, host)
		return driver.RowsAffected(1), nil

	case strings.HasPrefix(q, "INSERT INTO residency_link_redirects"):
		if !st.tables["residency_link_redirects"] {
			return nil, errors.New("table residency_link_redirects does not exist")
		}
		code := args[0].Value.(string)
		st.links[code] = fakePGLinkRow{
			code:         code,
			targetRegion: args[1].Value.(string),
			updatedAt:    args[2].Value.(time.Time),
		}
		return driver.RowsAffected(1), nil

	case strings.HasPrefix(q, "DELETE FROM residency_link_redirects"):
		if !st.tables["residency_link_redirects"] {
			return nil, errors.New("table residency_link_redirects does not exist")
		}
		code := args[0].Value.(string)
		if _, exists := st.links[code]; !exists {
			return driver.RowsAffected(0), nil
		}
		delete(st.links, code)
		return driver.RowsAffected(1), nil

	default:
		return nil, fmt.Errorf("unexpected exec SQL: %s", q)
	}
}

func queryFakePG(st *fakePGState, query string, args []driver.NamedValue) (driver.Rows, error) {
	q := strings.Join(strings.Fields(query), " ")

	switch {
	case strings.HasPrefix(q, "SELECT regions, primary_region, updated_at FROM residency_user_bindings WHERE uid = $1"):
		if !st.tables["residency_user_bindings"] {
			return nil, errors.New("table residency_user_bindings does not exist")
		}
		uid := args[0].Value.(string)
		row, ok := st.users[uid]
		if !ok {
			return &fakePGRows{cols: []string{"regions", "primary_region", "updated_at"}}, nil
		}
		return &fakePGRows{
			cols: []string{"regions", "primary_region", "updated_at"},
			rows: [][]driver.Value{{row.regions, row.primary, row.updatedAt}},
		}, nil

	case strings.HasPrefix(q, "SELECT region, updated_at FROM residency_domain_bindings WHERE host = $1"):
		if !st.tables["residency_domain_bindings"] {
			return nil, errors.New("table residency_domain_bindings does not exist")
		}
		host := args[0].Value.(string)
		row, ok := st.domains[host]
		if !ok {
			return &fakePGRows{cols: []string{"region", "updated_at"}}, nil
		}
		return &fakePGRows{
			cols: []string{"region", "updated_at"},
			rows: [][]driver.Value{{row.region, row.updatedAt}},
		}, nil

	case strings.HasPrefix(q, "SELECT target_region, updated_at FROM residency_link_redirects WHERE code = $1"):
		if !st.tables["residency_link_redirects"] {
			return nil, errors.New("table residency_link_redirects does not exist")
		}
		code := args[0].Value.(string)
		row, ok := st.links[code]
		if !ok {
			return &fakePGRows{cols: []string{"target_region", "updated_at"}}, nil
		}
		return &fakePGRows{
			cols: []string{"target_region", "updated_at"},
			rows: [][]driver.Value{{row.targetRegion, row.updatedAt}},
		}, nil

	default:
		return nil, fmt.Errorf("unexpected query SQL: %s", q)
	}
}

func openFakePostgresStore(t *testing.T) *PostgresStore {
	t.Helper()
	db, err := sql.Open(fakePGDriverName, t.Name())
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	s, err := NewPostgresStore(db)
	if err != nil {
		t.Fatalf("NewPostgresStore: %v", err)
	}
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return s
}

func TestNewPostgresStore_NilDB(t *testing.T) {
	if _, err := NewPostgresStore(nil); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("NewPostgresStore(nil) = %v, want ErrInvalidInput", err)
	}
}

func TestPostgresStore_CRUDOperations(t *testing.T) {
	ctx := context.Background()
	s := openFakePostgresStore(t)
	fixed := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return fixed }

	// Missing records return residency.ErrNotFound.
	if _, err := s.GetUserBinding(ctx, "usr_1"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetUserBinding missing = %v, want ErrNotFound", err)
	}
	if _, err := s.UnbindUserRegion(ctx, "usr_1", "eu"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("UnbindUserRegion missing = %v, want ErrNotFound", err)
	}
	if _, err := s.GetDomainBinding(ctx, "example.com"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetDomainBinding missing = %v, want ErrNotFound", err)
	}
	if err := s.DeleteDomainBinding(ctx, "example.com"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("DeleteDomainBinding missing = %v, want ErrNotFound", err)
	}
	if _, err := s.GetLinkRedirect(ctx, "c1"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetLinkRedirect missing = %v, want ErrNotFound", err)
	}
	if err := s.DeleteLinkRedirect(ctx, "c1"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("DeleteLinkRedirect missing = %v, want ErrNotFound", err)
	}

	// UserBinding lifecycle via transactions.
	ub, err := s.BindUserRegion(ctx, " usr_1 ", " EU ", false)
	if err != nil {
		t.Fatalf("BindUserRegion first: %v", err)
	}
	if ub.UID != "usr_1" || ub.Primary != "eu" || !slices.Equal(ub.Regions, []string{"eu"}) {
		t.Fatalf("unexpected first UserBinding: %+v", ub)
	}

	ub, err = s.BindUserRegion(ctx, "usr_1", "us", true)
	if err != nil {
		t.Fatalf("BindUserRegion second: %v", err)
	}
	if ub.Primary != "us" || !slices.Equal(ub.Regions, []string{"eu", "us"}) {
		t.Fatalf("unexpected second UserBinding: %+v", ub)
	}

	// Idempotent duplicate bind.
	ub, err = s.BindUserRegion(ctx, "usr_1", "eu", false)
	if err != nil {
		t.Fatalf("BindUserRegion duplicate: %v", err)
	}
	if ub.Primary != "us" || !slices.Equal(ub.Regions, []string{"eu", "us"}) {
		t.Fatalf("unexpected duplicate UserBinding: %+v", ub)
	}

	gotUB, err := s.GetUserBinding(ctx, "usr_1")
	if err != nil {
		t.Fatalf("GetUserBinding: %v", err)
	}
	if gotUB.Primary != "us" || !slices.Equal(gotUB.Regions, []string{"eu", "us"}) || !gotUB.UpdatedAt.Equal(fixed) {
		t.Fatalf("unexpected GetUserBinding: %+v", gotUB)
	}

	// Unbind primary promotes first remaining region.
	ub, err = s.UnbindUserRegion(ctx, "usr_1", "us")
	if err != nil {
		t.Fatalf("UnbindUserRegion us: %v", err)
	}
	if ub.Primary != "eu" || !slices.Equal(ub.Regions, []string{"eu"}) {
		t.Fatalf("unexpected UserBinding after unbind: %+v", ub)
	}

	// Unbind last region.
	ub, err = s.UnbindUserRegion(ctx, "usr_1", "eu")
	if err != nil {
		t.Fatalf("UnbindUserRegion last: %v", err)
	}
	if ub.Primary != "" || len(ub.Regions) != 0 {
		t.Fatalf("expected empty UserBinding, got %+v", ub)
	}

	// DomainBinding CRUD.
	db, err := s.PutDomainBinding(ctx, "TENANT.Example.com:8080.", "eu")
	if err != nil {
		t.Fatalf("PutDomainBinding: %v", err)
	}
	if db.Host != "tenant.example.com" || db.Region != "eu" {
		t.Fatalf("unexpected DomainBinding: %+v", db)
	}
	db, err = s.PutDomainBinding(ctx, "tenant.example.com", "us")
	if err != nil {
		t.Fatalf("PutDomainBinding upsert: %v", err)
	}
	if db.Region != "us" {
		t.Fatalf("unexpected upserted DomainBinding: %+v", db)
	}
	gotDB, err := s.GetDomainBinding(ctx, "tenant.example.com")
	if err != nil {
		t.Fatalf("GetDomainBinding: %v", err)
	}
	if gotDB.Region != "us" || !gotDB.UpdatedAt.Equal(fixed) {
		t.Fatalf("unexpected GetDomainBinding: %+v", gotDB)
	}
	if err := s.DeleteDomainBinding(ctx, "tenant.example.com"); err != nil {
		t.Fatalf("DeleteDomainBinding: %v", err)
	}
	if _, err := s.GetDomainBinding(ctx, "tenant.example.com"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetDomainBinding after delete = %v, want ErrNotFound", err)
	}

	// LinkRedirect CRUD.
	lr, err := s.PutLinkRedirect(ctx, "eu_link", "eu")
	if err != nil {
		t.Fatalf("PutLinkRedirect: %v", err)
	}
	if lr.Code != "eu_link" || lr.TargetRegion != "eu" {
		t.Fatalf("unexpected LinkRedirect: %+v", lr)
	}
	lr, err = s.PutLinkRedirect(ctx, "eu_link", "ap")
	if err != nil {
		t.Fatalf("PutLinkRedirect upsert: %v", err)
	}
	if lr.TargetRegion != "ap" {
		t.Fatalf("unexpected upserted LinkRedirect: %+v", lr)
	}
	gotLR, err := s.GetLinkRedirect(ctx, "eu_link")
	if err != nil {
		t.Fatalf("GetLinkRedirect: %v", err)
	}
	if gotLR.TargetRegion != "ap" || !gotLR.UpdatedAt.Equal(fixed) {
		t.Fatalf("unexpected GetLinkRedirect: %+v", gotLR)
	}
	if err := s.DeleteLinkRedirect(ctx, "eu_link"); err != nil {
		t.Fatalf("DeleteLinkRedirect: %v", err)
	}
	if _, err := s.GetLinkRedirect(ctx, "eu_link"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetLinkRedirect after delete = %v, want ErrNotFound", err)
	}
}

func TestPostgresStore_ValidationErrors(t *testing.T) {
	ctx := context.Background()
	s := openFakePostgresStore(t)

	if _, err := s.GetUserBinding(ctx, ""); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("GetUserBinding empty = %v, want ErrInvalidInput", err)
	}
	if _, err := s.BindUserRegion(ctx, "u1", "bad region", false); !errors.Is(err, residency.ErrInvalidRegion) {
		t.Fatalf("BindUserRegion bad region = %v, want ErrInvalidRegion", err)
	}
	if _, err := s.PutDomainBinding(ctx, "", "eu"); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("PutDomainBinding empty host = %v, want ErrInvalidInput", err)
	}
	if _, err := s.PutLinkRedirect(ctx, "c1", "BAD!"); !errors.Is(err, residency.ErrInvalidRegion) {
		t.Fatalf("PutLinkRedirect bad region = %v, want ErrInvalidRegion", err)
	}
}

func TestPostgresStore_ConcurrentStress(t *testing.T) {
	ctx := context.Background()
	s := openFakePostgresStore(t)
	regions := []string{"eu", "us", "ap"}

	const workers = 10
	const iterations = 25

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(id int) {
			defer wg.Done()
			uid := fmt.Sprintf("usr_%d", id%3)
			host := fmt.Sprintf("host-%d.example.com", id%3)
			code := fmt.Sprintf("code-%d", id%3)

			for i := 0; i < iterations; i++ {
				reg := regions[(id+i)%len(regions)]
				if _, err := s.BindUserRegion(ctx, uid, reg, i%2 == 0); err != nil {
					t.Errorf("BindUserRegion: %v", err)
					return
				}
				if _, err := s.GetUserBinding(ctx, uid); err != nil && !errors.Is(err, residency.ErrNotFound) {
					t.Errorf("GetUserBinding: %v", err)
					return
				}
				if i%4 == 0 {
					if _, err := s.UnbindUserRegion(ctx, uid, reg); err != nil && !errors.Is(err, residency.ErrNotFound) {
						t.Errorf("UnbindUserRegion: %v", err)
						return
					}
				}
				if _, err := s.PutDomainBinding(ctx, host, reg); err != nil {
					t.Errorf("PutDomainBinding: %v", err)
					return
				}
				if _, err := s.PutLinkRedirect(ctx, code, reg); err != nil {
					t.Errorf("PutLinkRedirect: %v", err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}
