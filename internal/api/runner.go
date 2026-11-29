package api

import (
	"bytes"
	"context"
	"errors"

	"github.com/AIProgramIngeneering2026/team-finir/internal/core"
)

type CoreRunner struct{ dispatcher *core.Dispatcher }

func NewCoreRunner(source core.VulnSource) (*CoreRunner, error) {
	registry, e := core.NewRegistry(core.GoModParser{}, core.NpmLockParser{})
	if e != nil {
		return nil, e
	}
	return &CoreRunner{dispatcher: core.NewDispatcher(registry, source)}, nil
}
func (r *CoreRunner) Run(ctx context.Context, job *core.Job, filename string, manifest []byte, progress func(string) error) (string, Report, *ScanError) {
	operation := "gomod"
	if filename == "package-lock.json" {
		operation = "npm"
	}
	var observe func(core.State) error
	if progress != nil {
		observe = func(state core.State) error { return progress(string(state)) }
	}
	result, e := r.dispatcher.RunObserved(ctx, job, operation, filename, bytes.NewReader(manifest), observe)
	if e != nil {
		if errors.Is(e, core.ErrCancelled) || job.State() == core.Cancelled {
			return string(core.Cancelled), Report{}, nil
		}
		if errors.Is(e, context.Canceled) && job.State() == core.Cancelled {
			return string(core.Cancelled), Report{}, nil
		}
		code := "internal"
		msg := "scan failed"
		var te *core.ToolError
		if errors.As(e, &te) {
			switch te.Code {
			case core.CodeManifestParse:
				code = "manifest_parse_error"
				msg = "manifest could not be parsed"
			case core.CodeSourceUnavailable:
				code = "vuln_source_unavailable"
				msg = "vulnerability source is unavailable"
			case core.CodeUnknownOperation, core.CodeInvalidParams:
				code = "internal"
				msg = "scan could not be completed"
			}
		}
		return string(job.State()), Report{}, &ScanError{Code: code, Message: msg}
	}
	out := Report{Summary: Summary{Packages: len(result.Packages)}, Findings: make([]Finding, 0, len(result.Findings)), Unchecked: make([]map[string]string, 0, len(result.Unchecked))}
	for _, f := range result.Findings {
		v := f.Vulnerability
		sev := v.Severity
		if sev == "" {
			sev = "UNKNOWN"
		}
		out.Findings = append(out.Findings, Finding{Package: f.Package.Name, Version: f.Package.Version, VulnID: v.ID, CVE: v.CVE, Summary: v.Summary, Severity: sev, FixedVersion: v.FixedVersion})
		out.Summary.Vulnerable++
		switch sev {
		case "CRITICAL":
			out.Summary.Critical++
		case "HIGH":
			out.Summary.High++
		case "MEDIUM":
			out.Summary.Medium++
		case "LOW":
			out.Summary.Low++
		default:
			out.Summary.Unknown++
		}
	}
	for _, u := range result.Unchecked {
		out.Unchecked = append(out.Unchecked, map[string]string{"package": u.Package.Name, "version": u.Package.Version, "reason": u.Reason})
	}
	return string(job.State()), out, nil
}
