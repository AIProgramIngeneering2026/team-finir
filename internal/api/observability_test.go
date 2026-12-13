package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"log/slog"

	"github.com/AIProgramIngeneering2026/team-finir/internal/osv"
	"github.com/AIProgramIngeneering2026/team-finir/internal/ports"
	"github.com/AIProgramIngeneering2026/team-finir/internal/storage/memory"
)

func TestLogsCorrelateSuccessfulAndFailedJobsWithoutManifestSecrets(t *testing.T) {
	const manifestSecret = "manifest-secret-canary-7f38"
	const providerSecret = "provider-body-secret-canary-1a29"

	var requests atomic.Int32
	fakeOSV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			t.Errorf("unexpected fake OSV path %q", r.URL.Path)
		}
		var body bytes.Buffer
		if _, err := body.ReadFrom(r.Body); err != nil {
			t.Errorf("read fake OSV request: %v", err)
		}
		requests.Add(1)
		if strings.Contains(body.String(), "example.com/failing") {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprint(w, providerSecret)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"results":[{}]}`)
	}))
	defer fakeOSV.Close()

	client, err := osv.NewWithOptions(osv.Options{
		BaseURL:          fakeOSV.URL + "/v1",
		AttemptTimeout:   time.Second,
		OperationTimeout: 2 * time.Second,
		RetryDelay:       time.Millisecond,
		MaxRetries:       0,
	})
	if err != nil {
		t.Fatal(err)
	}
	runner, err := NewCoreRunner(client)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelInfo}))
	store := memory.New()
	handler := NewWithLogger(store, runner, logger).Handler()

	createdIDs := make(map[string]string)
	for _, project := range []string{"success", "failing"} {
		dependency := "github.com/gorilla/mux"
		if project == "failing" {
			dependency = "example.com/failing"
		}
		manifest := []byte(fmt.Sprintf("module example.com/%s\n\ngo 1.25\n\nrequire %s v1.8.0\n\n// token=%s\n", project, dependency, manifestSecret))
		created := createRequest(t, handler, project, "go.mod", manifest, "")
		if created.Code != http.StatusAccepted {
			t.Fatalf("create %s status=%d body=%s", project, created.Code, created.Body)
		}
		requestID := created.Header().Get("X-Request-ID")
		if requestID == "" {
			t.Fatal("create response omitted X-Request-ID")
		}
		jobID := decodeMap(t, created)["id"].(string)
		createdIDs[jobID] = requestID
	}

	terminal := make(map[string]ports.Record)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && len(terminal) != len(createdIDs) {
		for id := range createdIDs {
			rec, getErr := store.Get(context.Background(), id)
			if getErr != nil {
				t.Fatal(getErr)
			}
			if rec.Status == "done" || rec.Status == "failed" {
				terminal[id] = rec
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(terminal) != len(createdIDs) {
		t.Fatalf("jobs did not finish: got %d terminal records", len(terminal))
	}

	statusRequestIDs := make(map[string]string)
	for id := range createdIDs {
		requestID := "status-" + id[:8]
		statusRequestIDs[id] = requestID
		req := httptest.NewRequest(http.MethodGet, "/v1/scans/"+id, nil)
		req.Header.Set("X-Request-ID", requestID)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != http.StatusOK {
			t.Fatalf("status request returned %d: %s", response.Code, response.Body)
		}
	}

	if got := requests.Load(); got != 2 {
		t.Fatalf("fake OSV received %d calls, want 2", got)
	}
	if strings.Contains(output.String(), manifestSecret) || strings.Contains(output.String(), providerSecret) {
		t.Fatalf("logs contain manifest or provider response data: %s", output.String())
	}

	entries := make([]map[string]any, 0)
	for _, line := range strings.Split(strings.TrimSpace(output.String()), "\n") {
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("invalid JSON log line %q: %v", line, err)
		}
		entries = append(entries, entry)
	}

	for id, createRequestID := range createdIDs {
		wantStatus := "done"
		wantOutcome := "success"
		wantErrorCode := ""
		if terminal[id].Status == "failed" {
			wantStatus, wantOutcome, wantErrorCode = "failed", "failure", "vuln_source_unavailable"
		}
		var started, finished, statusLogged bool
		for _, entry := range entries {
			if entry["job_id"] != id {
				continue
			}
			switch entry["event"] {
			case "job.started":
				started = entry["correlation_id"] == createRequestID && entry["operation"] == "gomod"
			case "job.finished":
				finished = entry["correlation_id"] == createRequestID && entry["status"] == wantStatus && entry["outcome"] == wantOutcome
				if wantErrorCode != "" {
					finished = finished && entry["error_code"] == wantErrorCode
				}
			case "http.request.completed":
				if entry["operation"] == "scan.get" && entry["correlation_id"] == statusRequestIDs[id] {
					statusLogged = true
				}
			}
		}
		if !started || !finished || !statusLogged {
			t.Fatalf("missing correlated lifecycle logs for job %s: started=%v finished=%v status=%v entries=%s", id, started, finished, statusLogged, output.String())
		}
	}
	for _, entry := range entries {
		if entry["event"] != "job.started" && entry["event"] != "job.finished" {
			continue
		}
		if entry["time"] == nil || entry["level"] == nil || entry["job_id"] == nil || entry["operation"] == nil {
			t.Fatalf("job event omitted required structured fields: %#v", entry)
		}
	}

	failedJobID := ""
	for _, entry := range entries {
		if entry["event"] == "job.finished" && entry["status"] == "failed" {
			failedJobID, _ = entry["job_id"].(string)
			break
		}
	}
	for _, entry := range entries {
		if entry["job_id"] != failedJobID {
			continue
		}
		encoded, _ := json.Marshal(entry)
		t.Logf("safe failed-job event: %s", encoded)
	}
}
