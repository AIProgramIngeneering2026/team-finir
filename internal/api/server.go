package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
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
	mu       sync.Mutex
	resumeMu sync.Mutex
	resumed  bool
	jobs     map[string]*runtimeJob
}
type runtimeJob struct{ cancel context.CancelFunc }

func New(store ports.Store, runner Runner) *Server {
	return &Server{store: store, runner: runner, jobs: make(map[string]*runtimeJob)}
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
	return requestID(normalizeMuxErrors(m))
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
	rec := ports.Record{ID: id, Project: project, Filename: header.Filename, Manifest: body, RequestHash: hash, Status: "created", CreatedAt: now}
	rec, replay, e := s.store.Create(r.Context(), rec, key)
	if e != nil {
		if errors.Is(e, ports.ErrIdempotencyConflict) {
			write(w, 422, map[string]any{"error": apiError{"idempotency_key_reused", "Idempotency-Key already used with a different request", map[string]any{"field": "Idempotency-Key"}}})
			return
		}
		fail(w, 500, "storage_unavailable", "storage is unavailable", "")
		return
	}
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
	_ = s.store.Finish(context.Background(), rec.ID, status, result, scanErr)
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
	if e := s.store.Ping(r.Context()); e != nil {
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
		if len(id) > 64 || strings.ContainsAny(id, "\r\n") {
			id = ""
		}
		if id == "" {
			b := make([]byte, 8)
			_, _ = rand.Read(b)
			id = hex.EncodeToString(b)
		}
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r)
	})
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
