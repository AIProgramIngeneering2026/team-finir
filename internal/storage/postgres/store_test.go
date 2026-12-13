package postgres

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/AIProgramIngeneering2026/team-finir/internal/ports"
	"github.com/AIProgramIngeneering2026/team-finir/internal/testutil"
)

func TestGooseMigrationsOnEmptyPostgresAndPersistence(t *testing.T) {
	dsn := testutil.PostgresDSN(t)
	s := openTestStore(t, dsn)
	ctx := context.Background()
	var version, count int
	if e := s.db.QueryRowContext(ctx, `SELECT MAX(version_id) FROM goose_db_version`).Scan(&version); e != nil || version != 3 {
		t.Fatalf("goose version=%d, want 3, err=%v", version, e)
	}
	if e := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=current_schema() AND table_name IN ('scans','idempotency_keys')`).Scan(&count); e != nil || count != 2 {
		t.Fatalf("tables=%d err=%v", count, e)
	}
	body := []byte("module example")
	r := ports.Record{ID: "scan-one", Project: "p", Filename: "go.mod", Manifest: body, RequestHash: ports.RequestHash("go.mod", body), Status: "created", CreatedAt: time.Now().UTC(), OriginRequestID: "request-source-1"}
	if _, _, e := s.Create(ctx, r, "persist-key"); e != nil {
		t.Fatal(e)
	}
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	// Reopening applies no duplicate migration and the Job remains persisted.
	reopened := openTestStore(t, dsn)
	got, e := reopened.Get(ctx, r.ID)
	if e != nil || got.Status != "created" || string(got.Manifest) != "module example" || got.OriginRequestID != r.OriginRequestID {
		t.Fatalf("persisted scan=%+v err=%v", got, e)
	}
	duplicate := r
	duplicate.ID = "scan-two"
	replayed, wasReplay, e := reopened.Create(ctx, duplicate, "persist-key")
	if e != nil || !wasReplay || replayed.ID != r.ID {
		t.Fatalf("idempotency key did not persist: %+v replay=%v err=%v", replayed, wasReplay, e)
	}
}

func TestConcurrentIdempotencyCreatesOneScan(t *testing.T) {
	s := openTestStore(t, testutil.PostgresDSN(t))
	ctx := context.Background()
	body := []byte("module x")
	base := ports.Record{Project: "p", Filename: "go.mod", Manifest: body, RequestHash: ports.RequestHash("go.mod", body), Status: "created", CreatedAt: time.Now().UTC()}
	var wg sync.WaitGroup
	ids := make(chan string, 2)
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := base
			r.ID = string(rune('a' + i))
			created, _, e := s.Create(ctx, r, "same-key")
			if e != nil {
				errs <- e
				return
			}
			ids <- created.ID
		}(i)
	}
	wg.Wait()
	close(ids)
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	first := ""
	for id := range ids {
		if first == "" {
			first = id
		} else if first != id {
			t.Fatalf("races created different scans %q %q", first, id)
		}
	}
	var n int
	if e := s.db.QueryRowContext(ctx, `SELECT count(*) FROM scans`).Scan(&n); e != nil || n != 1 {
		t.Fatalf("scan count %d, err %v", n, e)
	}
}

func TestSameKeyDifferentBodyConflicts(t *testing.T) {
	s := openTestStore(t, testutil.PostgresDSN(t))
	ctx := context.Background()
	body := []byte("one")
	r := ports.Record{ID: "first", Project: "p", Filename: "go.mod", Manifest: body, RequestHash: ports.RequestHash("go.mod", body), Status: "created", CreatedAt: time.Now().UTC()}
	if _, _, e := s.Create(ctx, r, "k"); e != nil {
		t.Fatal(e)
	}
	r.ID = "second"
	r.Manifest = []byte("two")
	r.RequestHash = ports.RequestHash(r.Filename, r.Manifest)
	if _, _, e := s.Create(ctx, r, "k"); !errors.Is(e, ports.ErrIdempotencyConflict) {
		t.Fatalf("got %v", e)
	}
}

func TestFinishPersistsStateAndResultAtomically(t *testing.T) {
	s := openTestStore(t, testutil.PostgresDSN(t))
	ctx := context.Background()
	r := ports.Record{ID: "atomic", Project: "p", Filename: "go.mod", Manifest: []byte("module x"), RequestHash: "h", Status: "parsing", CreatedAt: time.Now().UTC()}
	if _, _, e := s.Create(ctx, r, ""); e != nil {
		t.Fatal(e)
	}
	_, e := s.db.ExecContext(ctx, `CREATE FUNCTION fail_result() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced failure'; END $$`)
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.db.ExecContext(ctx, `CREATE TRIGGER fail_result BEFORE UPDATE OF result_json ON scans FOR EACH ROW EXECUTE FUNCTION fail_result()`)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Finish(ctx, r.ID, "done", map[string]string{"value": "x"}, nil); e == nil {
		t.Fatal("expected trigger failure")
	}
	got, e := s.Get(ctx, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if got.Status != "parsing" || len(got.Result) > 0 || got.CheckedAt != nil {
		t.Fatalf("partial update escaped rollback: %+v", got)
	}
	if _, e = s.db.ExecContext(ctx, `DROP TRIGGER fail_result ON scans`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.ExecContext(ctx, `DROP FUNCTION fail_result()`); e != nil {
		t.Fatal(e)
	}
	if e = s.Finish(ctx, r.ID, "done", map[string]string{"value": "ok"}, nil); e != nil {
		t.Fatal(e)
	}
	got, e = s.Get(ctx, r.ID)
	if e != nil || got.Status != "done" || len(got.Result) == 0 || got.CheckedAt == nil {
		t.Fatalf("finish result=%+v err=%v", got, e)
	}
}

func TestCancellationWinsIfRequestedBeforeFinishCommit(t *testing.T) {
	s := openTestStore(t, testutil.PostgresDSN(t))
	ctx := context.Background()
	r := ports.Record{ID: "cancel-race", Project: "p", Filename: "go.mod", Manifest: []byte("module x"), RequestHash: "h", Status: "parsing", CreatedAt: time.Now().UTC()}
	if _, _, e := s.Create(ctx, r, ""); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Cancel(ctx, r.ID); e != nil {
		t.Fatal(e)
	}
	if e := s.Finish(ctx, r.ID, "done", map[string]string{"sensitive": "must not publish"}, nil); e != nil {
		t.Fatal(e)
	}
	got, e := s.Get(ctx, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if got.Status != "cancelled" || len(got.Result) != 0 || got.CheckedAt != nil {
		t.Fatalf("cancel lost to late finish: %+v", got)
	}
}

func TestRecoverPreservesCancellationRequest(t *testing.T) {
	s := openTestStore(t, testutil.PostgresDSN(t))
	ctx := context.Background()
	r := ports.Record{ID: "recover-cancel", Project: "p", Filename: "go.mod", Manifest: []byte("module x"), RequestHash: "h", Status: "parsing", CreatedAt: time.Now().UTC()}
	if _, _, e := s.Create(ctx, r, ""); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Cancel(ctx, r.ID); e != nil {
		t.Fatal(e)
	}
	if e := s.Recover(ctx); e != nil {
		t.Fatal(e)
	}
	got, e := s.Get(ctx, r.ID)
	if e != nil || got.Status != "cancelled" || len(got.Error) != 0 {
		t.Fatalf("recovered cancelled scan=%+v err=%v", got, e)
	}
}

func TestPendingClaimsEachScanOnlyOnce(t *testing.T) {
	s := openTestStore(t, testutil.PostgresDSN(t))
	ctx := context.Background()
	for _, id := range []string{"pending-a", "pending-b"} {
		r := ports.Record{ID: id, Project: "p", Filename: "go.mod", Manifest: []byte("module x"), RequestHash: "h", Status: "created", CreatedAt: time.Now().UTC()}
		if _, _, e := s.Create(ctx, r, ""); e != nil {
			t.Fatal(e)
		}
	}
	first, e := s.Pending(ctx)
	if e != nil || len(first) != 2 {
		t.Fatalf("first claim=%d err=%v", len(first), e)
	}
	second, e := s.Pending(ctx)
	if e != nil || len(second) != 0 {
		t.Fatalf("second claim=%d err=%v", len(second), e)
	}
}

func TestDatabaseRejectsUnknownScanStatus(t *testing.T) {
	s := openTestStore(t, testutil.PostgresDSN(t))
	r := ports.Record{ID: "invalid-status", Project: "p", Filename: "go.mod", Manifest: []byte("module x"), RequestHash: "h", Status: "invented", CreatedAt: time.Now().UTC()}
	if _, _, e := s.Create(context.Background(), r, ""); e == nil {
		t.Fatal("database accepted an unknown status")
	}
}

func TestOnlyOneServiceInstanceCanOwnWorkers(t *testing.T) {
	dsn := testutil.PostgresDSN(t)
	first := openTestStore(t, dsn)
	second := openTestStore(t, dsn)
	if err := first.AcquireWorkerLock(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := second.AcquireWorkerLock(context.Background()); err == nil {
		t.Fatal("second service instance acquired the worker lock")
	}
}

func openTestStore(t *testing.T, dsn string) *Store {
	t.Helper()
	s, e := Open(context.Background(), dsn)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}
