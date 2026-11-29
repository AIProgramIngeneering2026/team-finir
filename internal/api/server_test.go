package api

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AIProgramIngeneering2026/team-finir/internal/core"
	"github.com/AIProgramIngeneering2026/team-finir/internal/storage/memory"
)

type fakeSource struct{}

func (fakeSource) QueryBatch(context.Context, []core.Package) ([]core.Match, []core.Unchecked, error) {
	return nil, nil, nil
}
func (fakeSource) GetVuln(context.Context, string, core.Package) (core.Vuln, error) {
	return core.Vuln{}, nil
}

type blockingRunner struct {
	started chan struct{}
	proceed chan struct{}
}

func (r blockingRunner) Run(_ context.Context, job *core.Job, _ string, _ []byte, _ func(string) error) (string, Report, *ScanError) {
	close(r.started)
	<-r.proceed
	if job.State() == core.Cancelled {
		return string(core.Cancelled), Report{}, nil
	}
	return string(core.Done), Report{}, nil
}

func testServer(t *testing.T) (*Server, *memory.Store) {
	t.Helper()
	s := memory.New()
	runner, e := NewCoreRunner(fakeSource{})
	if e != nil {
		t.Fatal(e)
	}
	server := New(s, runner)
	return server, s
}
func createRequest(t *testing.T, h http.Handler, project, filename string, body []byte, key string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if project != "" {
		_ = mw.WriteField("project", project)
	}
	if filename != "" {
		part, e := mw.CreateFormFile("file", filename)
		if e != nil {
			t.Fatal(e)
		}
		_, _ = part.Write(body)
	}
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/v1/scans", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}
func decodeMap(t *testing.T, r *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if e := json.Unmarshal(r.Body.Bytes(), &m); e != nil {
		t.Fatalf("invalid JSON: %s", r.Body.String())
	}
	return m
}

func TestCreateThenGetResultAndReplay(t *testing.T) {
	server, _ := testServer(t)
	h := server.Handler()
	created := createRequest(t, h, "service", "go.mod", []byte("module example.com/service\n"), "key-1")
	if created.Code != 202 {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body)
	}
	id := decodeMap(t, created)["id"].(string)
	deadline := time.Now().Add(2 * time.Second)
	var got *httptest.ResponseRecorder
	for time.Now().Before(deadline) {
		req := httptest.NewRequest(http.MethodGet, "/v1/scans/"+id, nil)
		got = httptest.NewRecorder()
		h.ServeHTTP(got, req)
		if strings.Contains(got.Body.String(), `"status":"done"`) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got.Code != 200 || !strings.Contains(got.Body.String(), `"summary"`) {
		t.Fatalf("get result status=%d body=%s", got.Code, got.Body)
	}
	replay := createRequest(t, h, "service", "go.mod", []byte("module example.com/service\n"), "key-1")
	if replay.Code != 200 || replay.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("replay status=%d headers=%v", replay.Code, replay.Header())
	}
	if decodeMap(t, replay)["id"] != id {
		t.Fatal("replay returned a different scan")
	}
}

func TestErrorsUseUnifiedShapeAndMeaningfulStatus(t *testing.T) {
	server, _ := testServer(t)
	h := server.Handler()
	cases := []struct {
		name, project, filename string
		body                    []byte
		wantStatus              int
		wantCode                string
	}{{"missing project", "", "go.mod", []byte("module x"), 400, "invalid_params"}, {"unsupported manifest", "p", "pom.xml", []byte("x"), 400, "unsupported_manifest"}, {"oversized", "p", "go.mod", bytes.Repeat([]byte("x"), maxManifest+1), 413, "manifest_too_large"}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := createRequest(t, h, tc.project, tc.filename, tc.body, "")
			if rr.Code != tc.wantStatus {
				t.Fatalf("status=%d body=%s", rr.Code, rr.Body)
			}
			m := decodeMap(t, rr)
			e, ok := m["error"].(map[string]any)
			if !ok || e["code"] != tc.wantCode || e["message"] == nil {
				t.Fatalf("bad error shape: %#v", m)
			}
			raw := rr.Body.String()
			for _, secret := range []string{"/Users/", "SELECT ", "goroutine ", "stack trace"} {
				if strings.Contains(raw, secret) {
					t.Fatalf("leaked internal detail %q", secret)
				}
			}
		})
	}
	missing := httptest.NewRecorder()
	h.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/v1/scans/unknown", nil))
	if missing.Code != 404 || decodeMap(t, missing)["error"].(map[string]any)["code"] != "scan_not_found" {
		t.Fatalf("404 contract mismatch: %s", missing.Body)
	}
}

func TestSameKeyDifferentBodyReturns422(t *testing.T) {
	server, _ := testServer(t)
	h := server.Handler()
	first := createRequest(t, h, "p", "go.mod", []byte("module one"), "stable-key")
	if first.Code != 202 {
		t.Fatal(first.Code)
	}
	second := createRequest(t, h, "p", "go.mod", []byte("module two"), "stable-key")
	if second.Code != 422 {
		t.Fatalf("status=%d body=%s", second.Code, second.Body)
	}
	e := decodeMap(t, second)["error"].(map[string]any)
	if e["code"] != "idempotency_key_reused" {
		t.Fatalf("unexpected error: %#v", e)
	}
}

func TestListPaginationAndCancel(t *testing.T) {
	server, _ := testServer(t)
	h := server.Handler()
	for i := 0; i < 2; i++ {
		rr := createRequest(t, h, "proj", "go.mod", []byte("module test"), "")
		if rr.Code != 202 {
			t.Fatal(rr.Code)
		}
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/scans?project=proj&limit=1", nil))
	if rr.Code != 200 {
		t.Fatalf("list status=%d %s", rr.Code, rr.Body)
	}
	m := decodeMap(t, rr)
	if len(m["items"].([]any)) != 1 || m["next_cursor"] == nil {
		t.Fatalf("bad page: %v", m)
	}
	// A not-yet-known ID must use the common 404 envelope on cancellation too.
	cr := httptest.NewRecorder()
	h.ServeHTTP(cr, httptest.NewRequest(http.MethodPost, "/v1/scans/missing/cancel", nil))
	if cr.Code != 404 {
		t.Fatalf("cancel status=%d body=%s", cr.Code, cr.Body)
	}
	badLimit := httptest.NewRecorder()
	h.ServeHTTP(badLimit, httptest.NewRequest(http.MethodGet, "/v1/scans?project=proj&limit=101", nil))
	if badLimit.Code != 400 || decodeMap(t, badLimit)["error"].(map[string]any)["code"] != "invalid_params" {
		t.Fatalf("limit validation mismatch: %d %s", badLimit.Code, badLimit.Body)
	}
	wrongMethod := httptest.NewRecorder()
	h.ServeHTTP(wrongMethod, httptest.NewRequest(http.MethodPatch, "/v1/scans/whatever", nil))
	if wrongMethod.Code != 405 || decodeMap(t, wrongMethod)["error"].(map[string]any)["code"] != "invalid_params" {
		t.Fatalf("method error contract mismatch: %d %s", wrongMethod.Code, wrongMethod.Body)
	}
}

func TestHealthAndReady(t *testing.T) {
	server, _ := testServer(t)
	for _, path := range []string{"/healthz", "/readyz"} {
		rr := httptest.NewRecorder()
		server.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		if rr.Code != 200 {
			t.Fatalf("%s status=%d body=%s", path, rr.Code, rr.Body)
		}
	}
}

func TestCancelActiveScanIsTerminalAndDoesNotPublishResult(t *testing.T) {
	store := memory.New()
	runner := blockingRunner{started: make(chan struct{}), proceed: make(chan struct{})}
	server := New(store, runner)
	h := server.Handler()
	created := createRequest(t, h, "p", "go.mod", []byte("module p"), "")
	id := decodeMap(t, created)["id"].(string)
	select {
	case <-runner.started:
	case <-time.After(time.Second):
		t.Fatal("worker did not start")
	}
	cancel := httptest.NewRecorder()
	h.ServeHTTP(cancel, httptest.NewRequest(http.MethodPost, "/v1/scans/"+id+"/cancel", nil))
	if cancel.Code != 202 {
		t.Fatalf("cancel status=%d body=%s", cancel.Code, cancel.Body)
	}
	close(runner.proceed)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		rec, e := store.Get(context.Background(), id)
		if e != nil {
			t.Fatal(e)
		}
		if rec.Status == "cancelled" {
			if len(rec.Result) != 0 {
				t.Fatalf("cancelled scan published a result: %s", rec.Result)
			}
			return
		}
		time.Sleep(time.Millisecond * 5)
	}
	t.Fatal("scan did not reach cancelled state")
}
