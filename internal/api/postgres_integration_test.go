package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AIProgramIngeneering2026/team-finir/internal/storage/postgres"
	"github.com/AIProgramIngeneering2026/team-finir/internal/testutil"
)

func TestPostgresHTTPScanPersistsAcrossStoreRestart(t *testing.T) {
	dsn := testutil.PostgresDSN(t)
	store, e := postgres.Open(context.Background(), dsn)
	if e != nil {
		t.Fatal(e)
	}
	runner, e := NewCoreRunner(fakeSource{})
	if e != nil {
		t.Fatal(e)
	}
	server := New(store, runner)
	h := server.Handler()
	created := createRequest(t, h, "persistent-project", "go.mod", []byte("module example.com/persistent\n"), "persistent-key")
	if created.Code != 202 {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body)
	}
	id := decodeMap(t, created)["id"].(string)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rec, e := store.Get(context.Background(), id)
		if e != nil {
			t.Fatal(e)
		}
		if rec.Status == "done" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	rec, e := store.Get(context.Background(), id)
	if e != nil || rec.Status != "done" || len(rec.Result) == 0 {
		t.Fatalf("scan was not completed: %+v err=%v", rec, e)
	}
	if e = store.Close(); e != nil {
		t.Fatal(e)
	}
	reopened, e := postgres.Open(context.Background(), dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	handler := New(reopened, nil).Handler()
	got := httptest.NewRecorder()
	handler.ServeHTTP(got, httptest.NewRequest(http.MethodGet, "/v1/scans/"+id, nil))
	if got.Code != 200 || !strings.Contains(got.Body.String(), `"status":"done"`) || !strings.Contains(got.Body.String(), `"summary"`) {
		t.Fatalf("persisted HTTP response %d: %s", got.Code, got.Body)
	}
}
