package postgres

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strconv"

	"github.com/AIProgramIngeneering2026/team-finir/internal/ports"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

type Store struct {
	db         *sql.DB
	workerConn *sql.Conn
}

func Open(ctx context.Context, dsn string) (*Store, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	s := &Store{db: db}
	if err = db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err = s.Migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}
func (s *Store) Close() error {
	if s.workerConn != nil {
		_ = s.workerConn.Close() // Closing the session releases its advisory lock.
	}
	return s.db.Close()
}
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// AcquireWorkerLock keeps this deployment to one active worker process per database.
// The worker registry and cancellation contexts are intentionally process-local.
func (s *Store) AcquireWorkerLock(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	var acquired bool
	if err = conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(724196131504)`).Scan(&acquired); err != nil {
		_ = conn.Close()
		return err
	}
	if !acquired {
		_ = conn.Close()
		return errors.New("another service instance already owns the scan worker lock")
	}
	s.workerConn = conn
	return nil
}
func (s *Store) Migrate(ctx context.Context) error {
	sub, err := fs.Sub(migrationFS, "migrations")
	if err != nil {
		return err
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, s.db, sub)
	if err != nil {
		return err
	}
	if _, err = provider.Up(ctx); err != nil {
		return fmt.Errorf("apply database migrations: %w", err)
	}
	return nil
}

var ErrIdempotencyConflict = ports.ErrIdempotencyConflict
var ErrNotFound = ports.ErrNotFound

func RequestHash(filename string, body []byte) string { return ports.RequestHash(filename, body) }

func (s *Store) Create(ctx context.Context, r ports.Record, key string) (ports.Record, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ports.Record{}, false, err
	}
	defer tx.Rollback()
	if key != "" {
		// Serialize a key's check and insert across processes, including the
		// case where neither transaction has inserted the key yet.
		lockKey := strconv.Itoa(len(r.Project)) + ":" + r.Project + key
		if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, lockKey); err != nil {
			return ports.Record{}, false, err
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM idempotency_keys WHERE project=$1 AND key=$2 AND expires_at<=now()`, r.Project, key); err != nil {
			return ports.Record{}, false, err
		}
		var id, hash string
		err = tx.QueryRowContext(ctx, `SELECT scan_id,request_hash FROM idempotency_keys WHERE project=$1 AND key=$2 AND expires_at>now()`, r.Project, key).Scan(&id, &hash)
		if err == nil {
			if hash != r.RequestHash {
				return ports.Record{}, false, ports.ErrIdempotencyConflict
			}
			prior, e := get(ctx, tx, id)
			if e != nil {
				return ports.Record{}, false, e
			}
			if e = tx.Commit(); e != nil {
				return ports.Record{}, false, e
			}
			return prior, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return ports.Record{}, false, err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO scans(id,project,filename,manifest,request_hash,status,created_at,origin_request_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, r.ID, r.Project, r.Filename, r.Manifest, r.RequestHash, r.Status, r.CreatedAt.UTC(), r.OriginRequestID)
	if err != nil {
		return ports.Record{}, false, err
	}
	if key != "" {
		var inserted sql.Result
		inserted, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys(project,key,request_hash,scan_id,expires_at) VALUES($1,$2,$3,$4,now()+interval '24 hours') ON CONFLICT (project,key) DO NOTHING`, r.Project, key, r.RequestHash, r.ID)
		if err != nil {
			return ports.Record{}, false, err
		}
		if n, rowsErr := inserted.RowsAffected(); rowsErr != nil {
			return ports.Record{}, false, rowsErr
		} else if n == 0 {
			var priorID, priorHash string
			if err = tx.QueryRowContext(ctx, `SELECT scan_id,request_hash FROM idempotency_keys WHERE project=$1 AND key=$2 AND expires_at>now()`, r.Project, key).Scan(&priorID, &priorHash); err != nil {
				return ports.Record{}, false, err
			}
			if priorHash != r.RequestHash {
				return ports.Record{}, false, ports.ErrIdempotencyConflict
			}
			if _, err = tx.ExecContext(ctx, `DELETE FROM scans WHERE id=$1`, r.ID); err != nil {
				return ports.Record{}, false, err
			}
			prior, getErr := get(ctx, tx, priorID)
			if getErr != nil {
				return ports.Record{}, false, getErr
			}
			if err = tx.Commit(); err != nil {
				return ports.Record{}, false, err
			}
			return prior, true, nil
		}
	}
	if err = tx.Commit(); err != nil {
		return ports.Record{}, false, err
	}
	return r, false, nil
}

type queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func get(ctx context.Context, q queryer, id string) (ports.Record, error) {
	var r ports.Record
	var checked sql.NullTime
	var result, errorJSON []byte
	err := q.QueryRowContext(ctx, `SELECT id,project,filename,manifest,request_hash,status,created_at,checked_at,result_json,error_json,attempts,cancel_requested,origin_request_id FROM scans WHERE id=$1`, id).Scan(&r.ID, &r.Project, &r.Filename, &r.Manifest, &r.RequestHash, &r.Status, &r.CreatedAt, &checked, &result, &errorJSON, &r.Attempts, &r.CancelRequested, &r.OriginRequestID)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ports.ErrNotFound
	}
	if err != nil {
		return r, err
	}
	if checked.Valid {
		r.CheckedAt = &checked.Time
	}
	r.Result = result
	r.Error = errorJSON
	return r, nil
}
func (s *Store) Get(ctx context.Context, id string) (ports.Record, error) { return get(ctx, s.db, id) }
func (s *Store) List(ctx context.Context, project string, limit, offset int) ([]ports.Record, bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM scans WHERE project=$1 ORDER BY created_at DESC,id DESC LIMIT $2 OFFSET $3`, project, limit+1, offset)
	if err != nil {
		return nil, false, err
	}
	ids := make([]string, 0, limit+1)
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, false, err
		}
		ids = append(ids, id)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, false, err
	}
	if err = rows.Close(); err != nil {
		return nil, false, err
	}
	more := len(ids) > limit
	if more {
		ids = ids[:limit]
	}
	out := make([]ports.Record, 0, len(ids))
	for _, id := range ids {
		r, e := s.Get(ctx, id)
		if e != nil {
			return nil, false, e
		}
		out = append(out, r)
	}
	return out, more, nil
}
func (s *Store) SetStatus(ctx context.Context, id, status string) error {
	res, e := s.db.ExecContext(ctx, `UPDATE scans SET status=$1 WHERE id=$2 AND (
		(status='created' AND $1='parsing') OR
		(status='parsing' AND $1 IN ('parsing','querying')) OR
		(status='querying' AND $1 IN ('querying','enriching')) OR
		(status='enriching' AND $1='enriching')
	)`, status, id)
	if e != nil {
		return e
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ports.ErrNotFound
	}
	return nil
}
func (s *Store) Finish(ctx context.Context, id, status string, result, errBody any) error {
	var rb, eb any
	if result != nil {
		b, e := json.Marshal(result)
		if e != nil {
			return e
		}
		rb = string(b)
	}
	if errBody != nil {
		b, e := json.Marshal(errBody)
		if e != nil {
			return e
		}
		eb = string(b)
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	res, e := tx.ExecContext(ctx, `UPDATE scans SET status=CASE WHEN cancel_requested THEN 'cancelled' ELSE $1 END,result_json=CASE WHEN cancel_requested THEN NULL ELSE $2::jsonb END,error_json=CASE WHEN cancel_requested THEN NULL ELSE $3::jsonb END,checked_at=CASE WHEN NOT cancel_requested AND $1 IN ('done','partial') THEN now() ELSE NULL END WHERE id=$4 AND status IN ('created','parsing','querying','enriching')`, status, rb, eb, id)
	if e != nil {
		return e
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ports.ErrNotFound
	}
	return tx.Commit()
}
func (s *Store) Cancel(ctx context.Context, id string) (ports.Record, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return ports.Record{}, e
	}
	defer tx.Rollback()
	var lockedID string
	e = tx.QueryRowContext(ctx, `SELECT id FROM scans WHERE id=$1 FOR UPDATE`, id).Scan(&lockedID)
	if errors.Is(e, sql.ErrNoRows) {
		return ports.Record{}, ports.ErrNotFound
	}
	if e != nil {
		return ports.Record{}, e
	}
	r, e := get(ctx, tx, id)
	if e != nil {
		return r, e
	}
	switch r.Status {
	case "created":
		_, e = tx.ExecContext(ctx, `UPDATE scans SET status='cancelled',cancel_requested=true WHERE id=$1`, id)
		r.Status = "cancelled"
		r.CancelRequested = true
	case "parsing", "querying", "enriching":
		_, e = tx.ExecContext(ctx, `UPDATE scans SET cancel_requested=true WHERE id=$1`, id)
		r.CancelRequested = true
	default:
		return r, ports.ErrScanFinished
	}
	if e != nil {
		return r, e
	}
	if e = tx.Commit(); e != nil {
		return r, e
	}
	return r, nil
}
func (s *Store) Recover(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scans SET status=CASE WHEN cancel_requested THEN 'cancelled' WHEN attempts+1>=3 THEN 'failed' ELSE 'created' END,attempts=attempts+1,error_json=CASE WHEN cancel_requested THEN NULL WHEN attempts+1>=3 THEN '{"code":"worker_lost","message":"worker stopped unexpectedly"}'::jsonb ELSE NULL END,result_json=NULL,checked_at=NULL WHERE status IN ('parsing','querying','enriching')`)
	return err
}
func (s *Store) Pending(ctx context.Context) ([]ports.Record, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	rows, e := tx.QueryContext(ctx, `WITH pending AS (
		SELECT id FROM scans WHERE status='created' ORDER BY created_at,id FOR UPDATE SKIP LOCKED
	) UPDATE scans AS s SET status='parsing' FROM pending WHERE s.id=pending.id RETURNING s.id`)
	if e != nil {
		return nil, e
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			return nil, e
		}
		ids = append(ids, id)
	}
	if e = rows.Err(); e != nil {
		rows.Close()
		return nil, e
	}
	if e = rows.Close(); e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	out := make([]ports.Record, 0, len(ids))
	for _, id := range ids {
		r, e := s.Get(ctx, id)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, nil
}

var _ ports.Store = (*Store)(nil)
