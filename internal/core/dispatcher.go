package core

import (
	"context"
	"errors"
	"fmt"
	"io"
)

type Result struct {
	Packages  []Package
	Unchecked []Unchecked
	Findings  []Finding
}

type Finding struct {
	Package       Package
	Vulnerability Vuln
}

type Dispatcher struct {
	registry *Registry
	source   VulnSource
}

func NewDispatcher(registry *Registry, source VulnSource) *Dispatcher {
	return &Dispatcher{registry: registry, source: source}
}

// Run executes one complete scan. The operation is resolved before the Job is
// claimed, so an unknown operation cannot leave a job stuck in parsing.
func (d *Dispatcher) Run(ctx context.Context, job *Job, operation, filename string, input io.Reader) (Result, error) {
	return d.RunObserved(ctx, job, operation, filename, input, nil)
}

// RunObserved reports committed state transitions to the application layer. A
// persistence failure ends this attempt rather than letting storage lag behind.
func (d *Dispatcher) RunObserved(ctx context.Context, job *Job, operation, filename string, input io.Reader, observe func(State) error) (Result, error) {
	if ctx == nil {
		return Result{}, invalid("context", "context is required")
	}
	if job == nil {
		return Result{}, invalid("job", "job is required")
	}
	if filename == "" {
		return Result{}, invalid("filename", "filename is required")
	}
	if input == nil {
		return Result{}, invalid("file", "file is required")
	}
	if d == nil || d.registry == nil {
		return Result{}, invalid("registry", "registry is required")
	}
	tool, err := d.registry.Get(operation)
	if err != nil {
		return Result{}, err
	}
	parser, err := asParser(tool)
	if err != nil {
		return Result{}, err
	}
	if !parser.CanParse(filename) {
		return Result{}, invalid("filename", "operation does not support filename")
	}
	if d.source == nil {
		return Result{}, invalid("source", "vulnerability source is required")
	}
	attempt, err := job.begin()
	if err != nil {
		return Result{}, err
	}
	if observe != nil {
		if err = observe(Parsing); err != nil {
			return Result{}, d.fail(job, attempt, err)
		}
	}
	runCtx := ctx

	if err = job.checkAttempt(attempt); err != nil {
		return Result{}, err
	}
	pkgs, unchecked, err := parser.Parse(runCtx, input)
	if err != nil {
		return Result{}, d.fail(job, attempt, err)
	}
	if err = job.transitionAttempt(attempt, Querying); err != nil {
		return Result{}, err
	}
	if observe != nil {
		if err = observe(Querying); err != nil {
			return Result{}, d.fail(job, attempt, err)
		}
	}
	if err = job.checkAttempt(attempt); err != nil {
		return Result{}, err
	}
	matches, unverified, err := d.source.QueryBatch(runCtx, pkgs)
	if err != nil {
		return Result{}, d.fail(job, attempt, err)
	}
	unchecked = append(unchecked, unverified...)
	if err = job.transitionAttempt(attempt, Enriching); err != nil {
		return Result{}, err
	}
	if observe != nil {
		if err = observe(Enriching); err != nil {
			return Result{}, d.fail(job, attempt, err)
		}
	}
	result := Result{Packages: pkgs, Unchecked: unchecked}
	for _, match := range matches {
		for _, id := range match.VulnIDs {
			if err = job.checkAttempt(attempt); err != nil {
				return Result{}, err
			}
			vuln, getErr := d.source.GetVuln(runCtx, id, match.Package)
			if getErr != nil {
				return Result{}, d.fail(job, attempt, getErr)
			}
			result.Findings = append(result.Findings, Finding{Package: match.Package, Vulnerability: vuln})
		}
	}
	outcome := Done
	if len(result.Unchecked) > 0 {
		outcome = Partial
	}
	_, err = job.finish(attempt, outcome)
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

func (d *Dispatcher) fail(job *Job, attempt uint64, cause error) error {
	state, err := job.finish(attempt, Failed)
	if errors.Is(err, ErrCancelled) || state == Cancelled {
		return ErrCancelled
	}
	if err != nil {
		return fmt.Errorf("tool failed (%v); finalize job: %w", cause, err)
	}
	return cause
}
