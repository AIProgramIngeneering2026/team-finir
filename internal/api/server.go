package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AIProgramIngeneering2026/team-finir/internal/core"
	"github.com/AIProgramIngeneering2026/team-finir/internal/ports"
)

const maxManifest = 1 << 20

var projectPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
var jobIDPattern = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

type Finding struct {
	Package      string `json:"package"`
	Version      string `json:"version"`
	VulnID       string `json:"vuln_id"`
	CVE          string `json:"cve,omitempty"`
	Summary      string `json:"summary"`
	Severity     string `json:"severity"`
	FixedVersion string `json:"fixed_version,omitempty"`
}
type Summary struct {
	Packages   int `json:"packages"`
	Vulnerable int `json:"vulnerable"`
	Critical   int `json:"critical"`
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Low        int `json:"low"`
	Unknown    int `json:"unknown"`
}
type Report struct {
	Summary   Summary             `json:"summary"`
	Findings  []Finding           `json:"findings"`
	Unchecked []map[string]string `json:"unchecked"`
}
type Runner interface {
	Run(context.Context, *core.Job, string, []byte, func(string) error) (string, Report, *ScanError)
}
type ScanError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Server struct {
	store    ports.Store
	runner   Runner
	logger   *slog.Logger
	mu       sync.Mutex
	resumeMu sync.Mutex
	resumed  bool
	jobs     map[string]*runtimeJob
}
type runtimeJob struct{ cancel context.CancelFunc }

func New(store ports.Store, runner Runner) *Server {
	return NewWithLogger(store, runner, slog.Default())
}
func NewWithLogger(store ports.Store, runner Runner, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{store: store, runner: runner, logger: logger, jobs: make(map[string]*runtimeJob)}
}
func (s *Server) Resume(ctx context.Context) error {
	s.resumeMu.Lock()
	defer s.resumeMu.Unlock()
	if s.resumed {
		return nil
	}
	if e := s.store.Recover(ctx); e != nil {
		return e
	}
	records, e := s.store.Pending(ctx)
	if e != nil {
		return e
	}
	for _, rec := range records {
		go s.run(rec)
	}
	s.resumed = true
	return nil
}
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	for _, route := range s.routes() {
		m.HandleFunc(route.Method+" "+route.Path, route.Handler)
	}
	return requestID(s.logRequests(normalizeMuxErrors(m)))
}

type Route struct {
	Method, Path string
	Handler      http.HandlerFunc
}

func (s *Server) routes() []Route {
	return []Route{
		{http.MethodPost, "/v1/scans", s.create},
		{http.MethodGet, "/v1/scans", s.list},
		{http.MethodGet, "/v1/scans/{id}", s.get},
		{http.MethodPost, "/v1/scans/{id}/cancel", s.cancel},
		{http.MethodGet, "/healthz", func(w http.ResponseWriter, r *http.Request) { write(w, 200, map[string]string{"status": "ok"}) }},
		{http.MethodGet, "/readyz", s.ready},
	}
}

type apiError struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

func fail(w http.ResponseWriter, status int, code, msg, field string) {
	d := map[string]any(nil)
	if field != "" {
		d = map[string]any{"field": field}
	}
	write(w, status, map[string]any{"error": apiError{code, msg, d}})
}
func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxManifest+(64<<10))
	if e := r.ParseMultipartForm(maxManifest); e != nil {
		var me *http.MaxBytesError
		if errors.As(e, &me) {
			fail(w, 413, "manifest_too_large", "manifest is larger than 1 MB", "file")
		} else {
			fail(w, 400, "invalid_params", "invalid multipart request", "file")
		}
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	if r.MultipartForm == nil || len(r.MultipartForm.Value) != 1 || len(r.MultipartForm.Value["project"]) != 1 || len(r.MultipartForm.File) != 1 || len(r.MultipartForm.File["file"]) != 1 {
		fail(w, 400, "invalid_params", "exactly one project field and one file are required", "request")
		return
	}
	project := r.FormValue("project")
	if !projectPattern.MatchString(project) {
		fail(w, 400, "invalid_params", "project must contain 1-100 letters, digits, dots, underscores or hyphens", "project")
		return
	}
	f, header, e := r.FormFile("file")
	if e != nil {
		fail(w, 400, "invalid_params", "field is required", "file")
		return
	}
	defer f.Close()
	if header.Filename != "go.mod" && header.Filename != "package-lock.json" {
		fail(w, 400, "unsupported_manifest", "unsupported manifest file", "file")
		return
	}
	body, e := io.ReadAll(io.LimitReader(f, maxManifest+1))
	if e != nil {
		fail(w, 400, "invalid_params", "cannot read manifest", "file")
		return
	}
	if len(body) > maxManifest {
		fail(w, 413, "manifest_too_large", "manifest is larger than 1 MB", "file")
		return
	}
	key := r.Header.Get("Idempotency-Key")
	_, keyProvided := r.Header[http.CanonicalHeaderKey("Idempotency-Key")]
	if keyProvided && (key == "" || len(key) > 255) {
		fail(w, 400, "invalid_idempotency_key", "Idempotency-Key must contain 1-255 bytes", "Idempotency-Key")
		return
	}
	id, e := newID()
	if e != nil {
		fail(w, 500, "internal", "internal error", "")
		return
	}
	now := time.Now().UTC()
	hash := ports.RequestHash(header.Filename, body)
	rec := ports.Record{ID: id, Project: project, Filename: header.Filename, Manifest: body, RequestHash: hash, Status: "created", CreatedAt: now, OriginRequestID: requestIDFrom(r.Context())}
	rec, replay, e := s.store.Create(r.Context(), rec, key)
	if e != nil {
		if errors.Is(e, ports.ErrIdempotencyConflict) {
			write(w, 422, map[string]any{"error": apiError{"idempotency_key_reused", "Idempotency-Key already used with a different request", map[string]any{"field": "Idempotency-Key"}}})
			return
		}
		fail(w, 500, "storage_unavailable", "storage is unavailable", "")
		return
	}
	s.logger.InfoContext(r.Context(), "scan.created",
		slog.String("event", "scan.created"),
		slog.String("correlation_id", requestIDFrom(r.Context())),
		slog.String("job_id", rec.ID),
		slog.String("operation", "scan.create"),
		slog.Bool("replayed", replay),
	)
	if !replay && s.runner != nil {
		go s.run(rec)
	}
	if replay {
		w.Header().Set("Idempotent-Replayed", "true")
		write(w, 200, created(rec))
	} else {
		write(w, 202, created(rec))
	}
}
func created(r ports.Record) map[string]any {
	return map[string]any{"id": r.ID, "status": r.Status, "created_at": r.CreatedAt}
}
func (s *Server) run(rec ports.Record) {
	ctx, cancel := context.WithCancel(context.Background())
	job := core.NewJob()
	operation := "gomod"
	if rec.Filename == "package-lock.json" {
		operation = "npm"
	}
	jobAttrs := []any{
		slog.String("correlation_id", rec.OriginRequestID),
		slog.String("job_id", rec.ID),
		slog.String("operation", operation),
	}
	s.logger.InfoContext(ctx, "job.started", append([]any{slog.String("event", "job.started")}, jobAttrs...)...)
	s.mu.Lock()
	s.jobs[rec.ID] = &runtimeJob{cancel: func() { _ = job.Cancel() }}
	s.mu.Unlock()
	defer func() { cancel(); s.mu.Lock(); delete(s.jobs, rec.ID); s.mu.Unlock() }()
	status, report, scanErr := s.runner.Run(ctx, job, rec.Filename, rec.Manifest, func(state string) error { return s.store.SetStatus(ctx, rec.ID, state) })
	if status == "" {
		status = "failed"
	}
	var result any
	if status == string(core.Done) || status == string(core.Partial) {
		result = report
	}
	finishErr := s.store.Finish(context.Background(), rec.ID, status, result, scanErr)
	if errors.Is(finishErr, ports.ErrNotFound) && status == string(core.Cancelled) {
		// Cancel may have made a still-queued scan terminal before its goroutine
		// reaches Finish. Treat that already-persisted terminal state as success.
		if persisted, err := s.store.Get(context.Background(), rec.ID); err == nil && persisted.Status == string(core.Cancelled) {
			finishErr = nil
		}
	}
	finalStatus := status
	if finishErr == nil {
		if persisted, err := s.store.Get(context.Background(), rec.ID); err == nil {
			finalStatus = persisted.Status
		}
	}
	level := slog.LevelInfo
	outcome := "success"
	errorCode := ""
	if finishErr != nil {
		level = slog.LevelError
		outcome = "error"
		errorCode = "storage_unavailable"
	} else if scanErr != nil {
		level = slog.LevelWarn
		outcome = "failure"
		errorCode = scanErr.Code
	} else if finalStatus == string(core.Failed) || finalStatus == string(core.Cancelled) {
		level = slog.LevelWarn
		outcome = finalStatus
	}
	attrs := []any{slog.String("event", "job.finished"), slog.String("outcome", outcome), slog.String("status", finalStatus)}
	if finalStatus != status {
		attrs = append(attrs, slog.String("runner_status", status))
	}
	if errorCode != "" {
		attrs = append(attrs, slog.String("error_code", errorCode))
	}
	attrs = append(attrs, jobAttrs...)
	s.logger.Log(ctx, level, "job.finished", attrs...)
}
func (s *Server) get(w http.ResponseWriter, r *http.Request) {
	rec, e := s.store.Get(r.Context(), r.PathValue("id"))
	if e != nil {
		if errors.Is(e, ports.ErrNotFound) {
			fail(w, 404, "scan_not_found", "scan not found", "id")
		} else {
			fail(w, 500, "storage_unavailable", "storage is unavailable", "")
		}
		return
	}
	var result Report
	result.Findings = []Finding{}
	result.Unchecked = []map[string]string{}
	if len(rec.Result) > 0 {
		_ = json.Unmarshal(rec.Result, &result)
	}
	var scanErr *ScanError
	if len(rec.Error) > 0 {
		_ = json.Unmarshal(rec.Error, &scanErr)
	}
	out := map[string]any{"id": rec.ID, "project": rec.Project, "filename": rec.Filename, "status": rec.Status, "cancel_requested": rec.CancelRequested, "created_at": rec.CreatedAt, "findings": result.Findings, "unchecked": result.Unchecked}
	if len(rec.Result) > 0 {
		out["summary"] = result.Summary
	}
	if rec.CheckedAt != nil {
		out["checked_at"] = rec.CheckedAt
	}
	if scanErr != nil {
		out["error"] = scanErr
	}
	write(w, 200, out)
}
func (s *Server) cancel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, e := s.store.Cancel(r.Context(), id)
	if e != nil {
		if errors.Is(e, ports.ErrNotFound) {
			fail(w, 404, "scan_not_found", "scan not found", "id")
		} else if errors.Is(e, ports.ErrScanFinished) {
			fail(w, 409, "scan_finished", "scan is already finished", "")
		} else {
			fail(w, 500, "storage_unavailable", "storage is unavailable", "")
		}
		return
	}
	s.mu.Lock()
	job := s.jobs[id]
	s.mu.Unlock()
	if job != nil {
		job.cancel()
	}
	write(w, 202, map[string]any{"id": rec.ID, "status": rec.Status, "cancel_requested": rec.CancelRequested})
}
func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	if e := s.store.Ping(ctx); e != nil {
		fail(w, 503, "storage_unavailable", "storage is unavailable", "")
		return
	}
	write(w, 200, map[string]string{"status": "ok"})
}
func newID() (string, error) {
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	x := hex.EncodeToString(b)
	return x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:], nil
}
func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if !requestIDPattern.MatchString(id) {
			id = ""
		}
		if id == "" {
			generated, err := newID()
			if err != nil {
				generated = strconv.FormatInt(time.Now().UnixNano(), 16)
			}
			id = generated
		}
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDContextKey{}, id)))
	})
}

type requestIDContextKey struct{}

func requestIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(requestIDContextKey{}).(string)
	return id
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		capture := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(capture, r)
		status := capture.status
		if status == 0 {
			status = http.StatusOK
		}
		attrs := []any{
			slog.String("event", "http.request.completed"),
			slog.String("correlation_id", requestIDFrom(r.Context())),
			slog.String("operation", requestOperation(r.Method, r.URL.Path)),
			slog.String("method", r.Method),
			slog.Int("status", status),
			slog.Duration("duration", time.Since(started)),
		}
		if id := jobIDFromPath(r.URL.Path); id != "" {
			attrs = append(attrs, slog.String("job_id", id))
		}
		level := slog.LevelInfo
		if status >= http.StatusInternalServerError {
			level = slog.LevelError
		}
		s.logger.Log(r.Context(), level, "http.request.completed", attrs...)
	})
}

func requestOperation(method, path string) string {
	switch {
	case method == http.MethodPost && path == "/v1/scans":
		return "scan.create"
	case method == http.MethodGet && path == "/v1/scans":
		return "scan.list"
	case method == http.MethodGet && jobIDFromPath(path) != "":
		return "scan.get"
	case method == http.MethodPost && strings.HasSuffix(path, "/cancel"):
		return "scan.cancel"
	case method == http.MethodGet && path == "/healthz":
		return "health.liveness"
	case method == http.MethodGet && path == "/readyz":
		return "health.readiness"
	default:
		return "http.unknown"
	}
}

func jobIDFromPath(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) != 3 && len(parts) != 4 {
		return ""
	}
	if parts[0] != "v1" || parts[1] != "scans" || !jobIDPattern.MatchString(parts[2]) {
		return ""
	}
	if len(parts) == 4 && parts[3] != "cancel" {
		return ""
	}
	return parts[2]
}

func normalizeMuxErrors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)
		if (rec.Code == http.StatusNotFound || rec.Code == http.StatusMethodNotAllowed) && !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
			if rec.Code == http.StatusMethodNotAllowed {
				if allow := rec.Header().Get("Allow"); allow != "" {
					w.Header().Set("Allow", allow)
				}
				fail(w, 405, "invalid_params", "method is not allowed", "")
			} else {
				fail(w, 404, "invalid_params", "endpoint not found", "")
			}
			return
		}
		for k, values := range rec.Header() {
			for _, v := range values {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
}
func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	project := r.URL.Query().Get("project")
	if !projectPattern.MatchString(project) {
		fail(w, 400, "invalid_params", "project must contain 1-100 letters, digits, dots, underscores or hyphens", "project")
		return
	}
	limit := 20
	if v := r.URL.Query().Get("limit"); v != "" {
		n, e := strconv.Atoi(v)
		if e != nil || n < 1 || n > 100 {
			fail(w, 400, "invalid_params", "limit must be between 1 and 100", "limit")
			return
		}
		limit = n
	}
	offset := 0
	if cur := r.URL.Query().Get("cursor"); cur != "" {
		b, e := base64.RawURLEncoding.DecodeString(cur)
		n, pe := strconv.Atoi(string(b))
		if e != nil || pe != nil || n < 0 {
			fail(w, 400, "invalid_params", "invalid cursor", "cursor")
			return
		}
		offset = n
	}
	items, more, e := s.store.List(r.Context(), project, limit, offset)
	if e != nil {
		fail(w, 500, "storage_unavailable", "storage is unavailable", "")
		return
	}
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		x := map[string]any{"id": it.ID, "filename": it.Filename, "status": it.Status, "created_at": it.CreatedAt}
		if it.CheckedAt != nil {
			x["checked_at"] = it.CheckedAt
		}
		out = append(out, x)
	}
	var next any
	if more {
		next = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset + limit)))
	}
	write(w, 200, map[string]any{"items": out, "next_cursor": next})
}
