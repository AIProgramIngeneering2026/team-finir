package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

type fakeSource struct {
	queryErr, getErr error
	queryCalls       *atomic.Int32
}

func (f fakeSource) QueryBatch(context.Context, []Package) ([]Match, []Unchecked, error) {
	if f.queryCalls != nil {
		f.queryCalls.Add(1)
	}
	if f.queryErr != nil {
		return nil, nil, f.queryErr
	}
	pkg := Package{Ecosystem: "Go", Name: "example.com/lib", Version: "1.2.0"}
	return []Match{{Package: pkg, VulnIDs: []string{"GO-1"}}}, nil, nil
}
func (f fakeSource) GetVuln(_ context.Context, id string, pkg Package) (Vuln, error) {
	if f.getErr != nil {
		return Vuln{}, f.getErr
	}
	return Vuln{ID: id, CVE: "CVE-2026-0001", Severity: "HIGH", FixedVersion: "1.2.1"}, nil
}

type gatedParser struct {
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

type gatedSource struct {
	entered  chan struct{}
	release  chan struct{}
	queryErr error
	getCalls atomic.Int32
}

func (s *gatedSource) QueryBatch(_ context.Context, _ []Package) ([]Match, []Unchecked, error) {
	close(s.entered)
	<-s.release
	if s.queryErr != nil {
		return nil, nil, s.queryErr
	}
	return nil, nil, nil
}

func (s *gatedSource) GetVuln(context.Context, string, Package) (Vuln, error) {
	s.getCalls.Add(1)
	return Vuln{}, nil
}

type gatedEnrichmentSource struct {
	entered  chan struct{}
	release  chan struct{}
	getCalls atomic.Int32
}

func (s *gatedEnrichmentSource) QueryBatch(context.Context, []Package) ([]Match, []Unchecked, error) {
	pkg := Package{Ecosystem: "Go", Name: "example.com/lib", Version: "1.2.0"}
	return []Match{{Package: pkg, VulnIDs: []string{"GO-1", "GO-2"}}}, nil, nil
}

func (s *gatedEnrichmentSource) GetVuln(context.Context, string, Package) (Vuln, error) {
	if s.getCalls.Add(1) == 1 {
		close(s.entered)
		<-s.release
	}
	return Vuln{ID: "GO-1"}, nil
}

func (p *gatedParser) Name() string              { return "gomod" }
func (p *gatedParser) CanParse(name string) bool { return strings.HasSuffix(name, "go.mod") }
func (p *gatedParser) Parse(ctx context.Context, _ io.Reader) ([]Package, []Unchecked, error) {
	p.calls.Add(1)
	close(p.entered)
	select {
	case <-p.release:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	return []Package{{Ecosystem: "Go", Name: "example.com/lib", Version: "1.2.0"}}, nil, nil
}

func registry(t *testing.T, tools ...Tool) *Registry {
	t.Helper()
	r, err := NewRegistry(tools...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func Test_dispatcher_successfulLifecycle_returnsResult(t *testing.T) {
	r := registry(t, GoModParser{}, NpmLockParser{})
	d := NewDispatcher(r, fakeSource{})
	job := NewJob()
	got, err := d.Run(context.Background(), job, "gomod", "go.mod", strings.NewReader("module app\nrequire example.com/lib v1.2.0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if job.State() != Done {
		t.Fatalf("state = %s, want done", job.State())
	}
	if len(got.Packages) != 1 || len(got.Findings) != 1 {
		t.Fatalf("unexpected result: %+v", got)
	}
}

func Test_registry_twoParserTools_areRegistered(t *testing.T) {
	r := registry(t, GoModParser{}, NpmLockParser{})
	for _, name := range []string{"gomod", "npm"} {
		if _, err := r.Get(name); err != nil {
			t.Errorf("Get(%q): %v", name, err)
		}
	}
}

type namedTool string

func (t namedTool) Name() string { return string(t) }

func Test_registry_invalidToolSets_returnToolError(t *testing.T) {
	tests := []struct {
		name    string
		tools   []Tool
		wantErr bool
		wantFld string
	}{
		{name: "unique names", tools: []Tool{namedTool("one"), namedTool("two")}},
		{name: "empty name", tools: []Tool{namedTool("")}, wantErr: true, wantFld: "tool"},
		{name: "duplicate name", tools: []Tool{namedTool("same"), namedTool("same")}, wantErr: true, wantFld: "tool.name"},
		{name: "nil tool", tools: []Tool{nil}, wantErr: true, wantFld: "tool"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewRegistry(tt.tools...)
			if !tt.wantErr {
				if err != nil {
					t.Fatalf("NewRegistry() error = %v", err)
				}
				return
			}
			var toolErr *ToolError
			if !errors.As(err, &toolErr) || toolErr.Code != CodeInvalidParams || toolErr.Field != tt.wantFld {
				t.Fatalf("NewRegistry() error = %v, want invalid params at %q", err, tt.wantFld)
			}
		})
	}
}

func Test_dispatcher_unknownOperationOrMissingFilename_returnsToolError(t *testing.T) {
	d := NewDispatcher(registry(t, GoModParser{}, NpmLockParser{}), fakeSource{})
	job := NewJob()
	_, err := d.Run(context.Background(), job, "nope", "go.mod", strings.NewReader(""))
	var toolErr *ToolError
	if !errors.As(err, &toolErr) || toolErr.Code != CodeUnknownOperation || toolErr.Field != "operation" {
		t.Fatalf("unexpected unknown-op error: %v", err)
	}
	if job.State() != Created {
		t.Fatalf("unknown operation changed state to %s", job.State())
	}
	_, err = d.Run(context.Background(), NewJob(), "gomod", "", strings.NewReader(""))
	if !errors.As(err, &toolErr) || toolErr.Code != CodeInvalidParams || toolErr.Field != "filename" {
		t.Fatalf("unexpected parameter error: %v", err)
	}
}

func Test_npmParser_scopedAndLinkedPackages_returnsExpectedPackages(t *testing.T) {
	input := `{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/@scope/lib":{"version":"2.0.0"},"node_modules/local":{"version":"1.0.0","link":true}}}`
	pkgs, unchecked, err := (NpmLockParser{}).Parse(context.Background(), strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "@scope/lib" {
		t.Fatalf("unexpected packages: %+v", pkgs)
	}
	if len(unchecked) != 1 || unchecked[0].Reason != "local_module" {
		t.Fatalf("unexpected unchecked: %+v", unchecked)
	}
}

func Test_npmParser_missingPackagesObject_returnsParseError(t *testing.T) {
	for _, input := range []string{
		`{"lockfileVersion":3}`,
		`{"lockfileVersion":3,"packages":null}`,
	} {
		_, _, err := (NpmLockParser{}).Parse(context.Background(), strings.NewReader(input))
		var toolErr *ToolError
		if !errors.As(err, &toolErr) || toolErr.Code != CodeManifestParse {
			t.Errorf("Parse(%s) error = %v, want manifest parse error", input, err)
		}
	}
}

func Test_goModParser_replaceDirectives_returnRemoteAndLocalPackages(t *testing.T) {
	input := "module app\nrequire (\n example.com/remote v1.2.0\n example.com/local v1.0.0\n)\nreplace example.com/remote => example.org/fork v1.3.0\nreplace example.com/local => ../local\n"
	pkgs, unchecked, err := (GoModParser{}).Parse(context.Background(), strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "example.org/fork" || pkgs[0].Version != "1.3.0" {
		t.Fatalf("unexpected packages: %+v", pkgs)
	}
	if len(unchecked) != 1 || unchecked[0].Reason != "local_module" {
		t.Fatalf("unexpected unchecked: %+v", unchecked)
	}
}

func Test_dispatcher_sourceFailure_marksJobFailed(t *testing.T) {
	d := NewDispatcher(registry(t, GoModParser{}, NpmLockParser{}), fakeSource{queryErr: errors.New("OSV unavailable")})
	job := NewJob()
	_, err := d.Run(context.Background(), job, "gomod", "go.mod", strings.NewReader("module app\n"))
	if err == nil {
		t.Fatal("expected source error")
	}
	if job.State() != Failed {
		t.Fatalf("state = %s, want failed", job.State())
	}
}

func Test_job_invalidTransitionsAndAttacks_preserveInvariants(t *testing.T) {
	t.Run("state transition API is not public", func(t *testing.T) {
		if _, ok := reflect.TypeOf(&Job{}).MethodByName("Transition"); ok {
			t.Fatal("Job exposes Transition; callers could bypass attempt checks")
		}
	})
	t.Run("Z1 double work", func(t *testing.T) {
		job := NewJob()
		if _, err := job.begin(); err != nil {
			t.Fatal(err)
		}
		if _, err := job.begin(); !errors.Is(err, ErrInvalidTransition) {
			t.Fatalf("second start accepted: %v", err)
		}
		if job.State() != Parsing {
			t.Fatalf("state = %s", job.State())
		}
	})
	t.Run("Z2 restart", func(t *testing.T) {
		job := NewJob()
		for i := 1; i <= 3; i++ {
			if _, err := job.begin(); err != nil {
				t.Fatal(err)
			}
			if i < 3 {
				if err := job.Restart(); err != nil {
					t.Fatal(err)
				}
			} else if err := job.Restart(); err != nil {
				t.Fatal(err)
			}
		}
		if job.State() != Failed {
			t.Fatalf("third lost attempt state = %s, want failed", job.State())
		}
	})
	t.Run("Z2 late worker after restart", func(t *testing.T) {
		job := NewJob()
		oldAttempt, err := job.begin()
		if err != nil {
			t.Fatal(err)
		}
		if err = job.Restart(); err != nil {
			t.Fatal(err)
		}
		newAttempt, err := job.begin()
		if err != nil {
			t.Fatal(err)
		}
		if err = job.transitionAttempt(oldAttempt, Querying); !errors.Is(err, ErrStaleAttempt) {
			t.Fatalf("old worker was not rejected: %v", err)
		}
		if job.State() != Parsing {
			t.Fatalf("old worker changed state to %s", job.State())
		}
		if err = job.transitionAttempt(newAttempt, Querying); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("cancel is preserved by restart", func(t *testing.T) {
		job := NewJob()
		if _, err := job.begin(); err != nil {
			t.Fatal(err)
		}
		if err := job.Cancel(); err != nil {
			t.Fatal(err)
		}
		if err := job.Restart(); err != nil {
			t.Fatal(err)
		}
		if job.State() != Cancelled {
			t.Fatalf("state after restart = %s, want cancelled", job.State())
		}
		if _, err := job.begin(); !errors.Is(err, ErrInvalidTransition) {
			t.Fatalf("cancelled job restarted: %v", err)
		}
	})
	t.Run("Z3 late result after cancel", func(t *testing.T) {
		p := &gatedParser{entered: make(chan struct{}), release: make(chan struct{})}
		var queryCalls atomic.Int32
		d := NewDispatcher(registry(t, p), fakeSource{queryCalls: &queryCalls})
		job := NewJob()
		done := make(chan error, 1)
		go func() {
			_, err := d.Run(context.Background(), job, "gomod", "go.mod", bytes.NewBufferString(""))
			done <- err
		}()
		<-p.entered
		if err := job.Cancel(); err != nil {
			t.Fatal(err)
		}
		close(p.release)
		if err := <-done; !errors.Is(err, ErrCancelled) {
			t.Fatalf("Run error = %v, want ErrCancelled", err)
		}
		if job.State() != Cancelled {
			t.Fatalf("late Tool result changed state to %s", job.State())
		}
		if p.calls.Load() != 1 {
			t.Fatalf("parser calls = %d", p.calls.Load())
		}
		if queryCalls.Load() != 0 {
			t.Fatalf("vulnerability source called %d times after cancellation", queryCalls.Load())
		}
	})
	t.Run("Z4 two outcomes", func(t *testing.T) {
		job := NewJob()
		attempt, err := job.begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = job.finish(attempt, Failed); err != nil {
			t.Fatal(err)
		}
		if _, err = job.finish(attempt, Done); !errors.Is(err, ErrInvalidTransition) {
			t.Fatalf("second outcome accepted: %v", err)
		}
	})
	t.Run("Z5 success without work", func(t *testing.T) {
		job := NewJob()
		attempt, err := job.begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := job.finish(attempt, Done); !errors.Is(err, ErrInvalidTransition) {
			t.Fatalf("success accepted: %v", err)
		}
	})
	t.Run("Z6 repeat successful job", func(t *testing.T) {
		job := NewJob()
		attempt, err := job.begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := job.transitionAttempt(attempt, Querying); err != nil {
			t.Fatal(err)
		}
		if err := job.transitionAttempt(attempt, Enriching); err != nil {
			t.Fatal(err)
		}
		if _, err := job.finish(attempt, Done); err != nil {
			t.Fatal(err)
		}
		if _, err := job.begin(); !errors.Is(err, ErrInvalidTransition) {
			t.Fatalf("completed job restarted: %v", err)
		}
	})
}

func Test_dispatcher_cancelWhileQuerying_returnsCancelledError(t *testing.T) {
	source := &gatedSource{entered: make(chan struct{}), release: make(chan struct{})}
	d := NewDispatcher(registry(t, GoModParser{}), source)
	job := NewJob()
	done := make(chan error, 1)
	go func() {
		_, err := d.Run(context.Background(), job, "gomod", "go.mod", strings.NewReader("module app\n"))
		done <- err
	}()
	<-source.entered
	if err := job.Cancel(); err != nil {
		t.Fatal(err)
	}
	close(source.release)
	if err := <-done; !errors.Is(err, ErrCancelled) {
		t.Fatalf("Run error = %v, want ErrCancelled", err)
	}
	if job.State() != Cancelled {
		t.Fatalf("state = %s, want cancelled", job.State())
	}
	if got := source.getCalls.Load(); got != 0 {
		t.Fatalf("GetVuln called %d times after cancellation", got)
	}
}

func Test_dispatcher_cancelAndQueryFailure_returnsCancelledError(t *testing.T) {
	source := &gatedSource{
		entered:  make(chan struct{}),
		release:  make(chan struct{}),
		queryErr: errors.New("OSV unavailable"),
	}
	d := NewDispatcher(registry(t, GoModParser{}), source)
	job := NewJob()
	done := make(chan error, 1)
	go func() {
		_, err := d.Run(context.Background(), job, "gomod", "go.mod", strings.NewReader("module app\n"))
		done <- err
	}()
	<-source.entered
	if err := job.Cancel(); err != nil {
		t.Fatal(err)
	}
	close(source.release)
	if err := <-done; !errors.Is(err, ErrCancelled) {
		t.Fatalf("Run error = %v, want ErrCancelled", err)
	}
	if job.State() != Cancelled {
		t.Fatalf("state = %s, want cancelled", job.State())
	}
}

func Test_dispatcher_cancelBetweenEnrichmentCalls_skipsNextCall(t *testing.T) {
	source := &gatedEnrichmentSource{entered: make(chan struct{}), release: make(chan struct{})}
	d := NewDispatcher(registry(t, GoModParser{}), source)
	job := NewJob()
	done := make(chan error, 1)
	go func() {
		_, err := d.Run(context.Background(), job, "gomod", "go.mod", strings.NewReader("module app\n"))
		done <- err
	}()
	<-source.entered
	if err := job.Cancel(); err != nil {
		t.Fatal(err)
	}
	close(source.release)
	if err := <-done; !errors.Is(err, ErrCancelled) {
		t.Fatalf("Run error = %v, want ErrCancelled", err)
	}
	if got := source.getCalls.Load(); got != 1 {
		t.Fatalf("GetVuln calls = %d, want only the in-flight call", got)
	}
	if job.State() != Cancelled {
		t.Fatalf("state = %s, want cancelled", job.State())
	}
}

func Test_dispatcher_concurrentRunOnOneJob_rejectsSecondRun(t *testing.T) {
	p := &gatedParser{entered: make(chan struct{}), release: make(chan struct{})}
	d := NewDispatcher(registry(t, p), fakeSource{})
	job := NewJob()
	done := make(chan error, 1)
	go func() {
		_, err := d.Run(context.Background(), job, "gomod", "go.mod", strings.NewReader(""))
		done <- err
	}()
	<-p.entered
	_, err := d.Run(context.Background(), job, "gomod", "go.mod", strings.NewReader(""))
	if !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("concurrent run error = %v", err)
	}
	close(p.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if p.calls.Load() != 1 {
		t.Fatalf("parser called %d times", p.calls.Load())
	}
}

func Test_job_cancelBeforeWork_makesJobTerminal(t *testing.T) {
	job := NewJob()
	if err := job.Cancel(); err != nil {
		t.Fatal(err)
	}
	if _, err := job.begin(); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("cancelled job started: %v", err)
	}
}

func Test_goModParser_invalidSyntax_returnsParseError(t *testing.T) {
	_, _, err := (GoModParser{}).Parse(context.Background(), strings.NewReader("require broken\n"))
	var toolErr *ToolError
	if !errors.As(err, &toolErr) || toolErr.Code != CodeManifestParse {
		t.Fatalf("unexpected parse error: %v", err)
	}
}
