package osv

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AIProgramIngeneering2026/team-finir/internal/api"
	"github.com/AIProgramIngeneering2026/team-finir/internal/core"
)

func Test_queryBatch_resultCountMismatch_failsProjectScan(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			t.Errorf("request = %s %s, want POST /v1/querybatch", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[]}`))
	}))
	defer server.Close()

	client := testClient(t, server.URL+"/v1", 100*time.Millisecond, time.Second, time.Millisecond, 0)
	runner, err := api.NewCoreRunner(client)
	if err != nil {
		t.Fatal(err)
	}
	job := core.NewJob()
	status, report, scanErr := runner.Run(context.Background(), job, "go.mod", []byte("module app\nrequire example.com/lib v1.2.0\n"), nil)
	if scanErr == nil || status != string(core.Failed) || job.State() != core.Failed {
		t.Fatalf("status=%s job=%s report=%+v error=%+v; want failed scan for incomplete OSV response", status, job.State(), report, scanErr)
	}
	if scanErr.Code != "vuln_source_unavailable" {
		t.Fatalf("scan error code=%q, want vuln_source_unavailable", scanErr.Code)
	}
	if report.Summary.Packages != 0 || len(report.Findings) != 0 {
		t.Fatalf("failed scan exposed a partial report: %+v", report)
	}
}

func Test_queryBatch_nullResultEntry_returnsContractError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[null]}`))
	}))
	defer server.Close()
	client := testClient(t, server.URL+"/v1", 100*time.Millisecond, time.Second, time.Millisecond, 0)

	_, _, err := client.QueryBatch(context.Background(), []core.Package{{Name: "x", Ecosystem: "Go", Version: "1.0.0"}})
	assertUnavailable(t, err)
}

func Test_queryBatch_sendsOSVRequestShape(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			t.Errorf("request = %s %s, want POST /v1/querybatch", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type=%q, want application/json", got)
		}
		var payload struct {
			Queries []struct {
				Package struct {
					Name      string `json:"name"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if len(payload.Queries) != 1 || payload.Queries[0].Package.Name != "example.com/lib" || payload.Queries[0].Package.Ecosystem != "Go" || payload.Queries[0].Version != "1.2.0" {
			t.Errorf("query payload=%+v", payload)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GO-2026-1"}]}]}`))
	}))
	defer server.Close()

	client := testClient(t, server.URL+"/v1", 100*time.Millisecond, time.Second, time.Millisecond, 0)
	matches, unchecked, err := client.QueryBatch(context.Background(), []core.Package{{Name: "example.com/lib", Ecosystem: "Go", Version: "1.2.0"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 || len(matches[0].VulnIDs) != 1 || matches[0].VulnIDs[0] != "GO-2026-1" || len(unchecked) != 0 {
		t.Fatalf("matches=%+v unchecked=%+v", matches, unchecked)
	}
}

func Test_dispatcher_validOSVResponses_returnFinding(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/v1/querybatch":
			if r.Method != http.MethodPost {
				t.Errorf("querybatch method=%s, want POST", r.Method)
			}
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GO-2026-1"}]}]}`))
		case "/v1/vulns/GO-2026-1":
			if r.Method != http.MethodGet {
				t.Errorf("vulnerability method=%s, want GET", r.Method)
			}
			_, _ = w.Write([]byte(`{"id":"GO-2026-1","aliases":["CVE-2026-1234"],"summary":"example issue","affected":[{"package":{"name":"example.com/lib"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1.2.1"}]}]}]}`))
		default:
			t.Errorf("unexpected request path %q", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := testClient(t, server.URL+"/v1", 100*time.Millisecond, time.Second, time.Millisecond, 0)
	runner, err := api.NewCoreRunner(client)
	if err != nil {
		t.Fatal(err)
	}
	job := core.NewJob()
	status, report, scanErr := runner.Run(context.Background(), job, "go.mod", []byte("module app\nrequire example.com/lib v1.2.0\n"), nil)
	if scanErr != nil || status != string(core.Done) || job.State() != core.Done {
		t.Fatalf("status=%s job=%s error=%+v", status, job.State(), scanErr)
	}
	if report.Summary.Vulnerable != 1 || len(report.Findings) != 1 {
		t.Fatalf("report=%+v, want one vulnerability finding", report)
	}
	finding := report.Findings[0]
	if finding.VulnID != "GO-2026-1" || finding.CVE != "CVE-2026-1234" || finding.FixedVersion != "1.2.1" || finding.Summary != "example issue" {
		t.Fatalf("finding=%+v", finding)
	}
}

func Test_queryBatch_wrongContentType_readsBodyAndFailsContract(t *testing.T) {
	read := &atomic.Bool{}
	client := testClient(t, "http://osv.test/v1", 100*time.Millisecond, time.Second, time.Millisecond, 0)
	client.http.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/plain"}},
			Body:       &observedBody{reader: strings.NewReader(`{"results":[]}`), read: read},
			Request:    r,
		}, nil
	})

	_, _, err := client.QueryBatch(context.Background(), []core.Package{{Name: "x", Ecosystem: "Go", Version: "1.0.0"}})
	var toolErr *core.ToolError
	if !errors.As(err, &toolErr) || toolErr.Code != core.CodeSourceUnavailable {
		t.Fatalf("QueryBatch error=%v, want source-unavailable contract error", err)
	}
	if !read.Load() {
		t.Fatal("response body was not read before the header contract was checked")
	}
}

func Test_queryBatch_temporary503_retriesOnceAndSucceeds(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("temporary outage"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{}]}`))
	}))
	defer server.Close()
	client := testClient(t, server.URL+"/v1", 100*time.Millisecond, time.Second, time.Millisecond, 1)

	matches, _, err := client.QueryBatch(context.Background(), []core.Package{{Name: "x", Ecosystem: "Go", Version: "1.0.0"}})
	if err != nil || len(matches) != 0 {
		t.Fatalf("matches=%+v error=%v", matches, err)
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("attempts=%d, want initial request plus one retry", got)
	}
}

func Test_queryBatch_permanent400_doesNotRetry(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("invalid query"))
	}))
	defer server.Close()
	client := testClient(t, server.URL+"/v1", 100*time.Millisecond, time.Second, time.Millisecond, 3)

	_, _, err := client.QueryBatch(context.Background(), []core.Package{{Name: "x", Ecosystem: "Go", Version: "1.0.0"}})
	assertUnavailable(t, err)
	if got := attempts.Load(); got != 1 {
		t.Fatalf("attempts=%d, want no retry after HTTP 400", got)
	}
}

func Test_queryBatch_temporaryFailures_stopAtRetryLimit(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client := testClient(t, server.URL+"/v1", 100*time.Millisecond, time.Second, time.Millisecond, 2)

	_, _, err := client.QueryBatch(context.Background(), []core.Package{{Name: "x", Ecosystem: "Go", Version: "1.0.0"}})
	assertUnavailable(t, err)
	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempts=%d, want 3 total requests for 2 retries", got)
	}
}

func Test_queryBatch_slowServer_respectsAttemptAndOperationTimeouts(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		time.Sleep(200 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{}]}`))
	}))
	defer server.Close()
	client := testClient(t, server.URL+"/v1", 35*time.Millisecond, 100*time.Millisecond, 50*time.Millisecond, 5)

	started := time.Now()
	_, _, err := client.QueryBatch(context.Background(), []core.Package{{Name: "x", Ecosystem: "Go", Version: "1.0.0"}})
	elapsed := time.Since(started)
	assertUnavailable(t, err)
	if got := attempts.Load(); got != 2 {
		t.Fatalf("attempts=%d, want first attempt timeout and operation deadline to stop the next retry", got)
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("operation took %s; expected bounded completion within 300ms", elapsed)
	}
}

func testClient(t *testing.T, baseURL string, attemptTimeout, operationTimeout, retryDelay time.Duration, retries int) *Client {
	t.Helper()
	client, err := NewWithOptions(Options{
		BaseURL:          baseURL,
		AttemptTimeout:   attemptTimeout,
		OperationTimeout: operationTimeout,
		RetryDelay:       retryDelay,
		MaxRetries:       retries,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func assertUnavailable(t *testing.T, err error) {
	t.Helper()
	var toolErr *core.ToolError
	if !errors.As(err, &toolErr) || toolErr.Code != core.CodeSourceUnavailable {
		t.Fatalf("error=%v, want %s", err, core.CodeSourceUnavailable)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type observedBody struct {
	reader *strings.Reader
	read   *atomic.Bool
}

func (b *observedBody) Read(p []byte) (int, error) {
	b.read.Store(true)
	return b.reader.Read(p)
}

func (*observedBody) Close() error { return nil }

var _ io.ReadCloser = (*observedBody)(nil)
