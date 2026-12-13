package api

import (
	"bytes"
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
	createRequestID := created.Header().Get("X-Request-ID")
	if createRequestID == "" {
		t.Fatal("create response omitted X-Request-ID")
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
	if e != nil || rec.Status != "done" || len(rec.Result) == 0 || rec.OriginRequestID != createRequestID {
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
	persisted, e := reopened.Get(context.Background(), id)
	if e != nil || persisted.OriginRequestID != createRequestID {
		t.Fatalf("creation correlation id did not survive PostgreSQL restart: %+v err=%v", persisted, e)
	}
	handler := New(reopened, nil).Handler()
	got := httptest.NewRecorder()
	handler.ServeHTTP(got, httptest.NewRequest(http.MethodGet, "/v1/scans/"+id, nil))
	if got.Code != 200 || !strings.Contains(got.Body.String(), `"status":"done"`) || !strings.Contains(got.Body.String(), `"summary"`) {
		t.Fatalf("persisted HTTP response %d: %s", got.Code, got.Body)
	}
}

func TestPostgresAPIIdempotencyErrorsAndResult(t *testing.T) {
	dsn := testutil.PostgresDSN(t)
	store, err := postgres.Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	runner, err := NewCoreRunner(fakeSource{})
	if err != nil {
		t.Fatal(err)
	}
	h := New(store, runner).Handler()

	body := []byte("module example.com/integration\n")
	created := createRequest(t, h, "postgres-project", "go.mod", body, "postgres-key")
	if created.Code != http.StatusAccepted {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body)
	}
	id, ok := decodeMap(t, created)["id"].(string)
	if !ok || id == "" {
		t.Fatalf("create response omitted id: %s", created.Body)
	}

	deadline := time.Now().Add(5 * time.Second)
	var result *httptest.ResponseRecorder
	for time.Now().Before(deadline) {
		result = httptest.NewRecorder()
		h.ServeHTTP(result, httptest.NewRequest(http.MethodGet, "/v1/scans/"+id, nil))
		if strings.Contains(result.Body.String(), `"status":"done"`) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if result == nil || result.Code != http.StatusOK || !strings.Contains(result.Body.String(), `"summary"`) {
		t.Fatalf("scan result status=%v body=%v", result, result)
	}

	replay := createRequest(t, h, "postgres-project", "go.mod", body, "postgres-key")
	if replay.Code != http.StatusOK || replay.Header().Get("Idempotent-Replayed") != "true" || decodeMap(t, replay)["id"] != id {
		t.Fatalf("identical idempotent request did not replay original response: %d %s", replay.Code, replay.Body)
	}
	conflict := createRequest(t, h, "postgres-project", "go.mod", []byte("module changed\n"), "postgres-key")
	if conflict.Code != http.StatusUnprocessableEntity {
		t.Fatalf("same key with different body status=%d body=%s", conflict.Code, conflict.Body)
	}
	if got := decodeMap(t, conflict)["error"].(map[string]any)["code"]; got != "idempotency_key_reused" {
		t.Fatalf("conflict code=%v", got)
	}

	// These API errors are exercised with the same real PostgreSQL-backed server.
	errorCases := []struct {
		name, project, filename string
		body                    []byte
		wantStatus              int
		wantCode                string
	}{
		{name: "missing project", filename: "go.mod", body: []byte("module x"), wantStatus: http.StatusBadRequest, wantCode: "invalid_params"},
		{name: "unsupported manifest", project: "p", filename: "pom.xml", body: []byte("x"), wantStatus: http.StatusBadRequest, wantCode: "unsupported_manifest"},
		{name: "oversized manifest", project: "p", filename: "go.mod", body: bytes.Repeat([]byte("x"), maxManifest+1), wantStatus: http.StatusRequestEntityTooLarge, wantCode: "manifest_too_large"},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			response := createRequest(t, h, tc.project, tc.filename, tc.body, "")
			if response.Code != tc.wantStatus {
				t.Fatalf("status=%d body=%s, want %d", response.Code, response.Body, tc.wantStatus)
			}
			payload := decodeMap(t, response)
			apiErr, ok := payload["error"].(map[string]any)
			if !ok || apiErr["code"] != tc.wantCode || apiErr["message"] == "" {
				t.Fatalf("error does not use the documented envelope: %#v", payload)
			}
		})
	}
}
