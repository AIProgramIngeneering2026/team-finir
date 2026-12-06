package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/AIProgramIngeneering2026/team-finir/internal/core"
)

const (
	endpoint          = "https://api.osv.dev/v1"
	maxResponseBytes  = 32 << 20
	defaultAttempt    = 8 * time.Second
	defaultOperation  = 15 * time.Second
	defaultRetryDelay = 100 * time.Millisecond
)

// Options configures timeouts, retries, and the OSV API address. MaxRetries
// counts retries after the first attempt; zero disables retries.
type Options struct {
	BaseURL          string
	AttemptTimeout   time.Duration
	OperationTimeout time.Duration
	RetryDelay       time.Duration
	MaxRetries       int
}

type Client struct {
	http             *http.Client
	base             string
	attemptTimeout   time.Duration
	operationTimeout time.Duration
	retryDelay       time.Duration
	maxRetries       int
}

// New returns a client for OSV with an 8-second attempt timeout, a 15-second
// operation budget, and at most one retry for transient failures.
func New() *Client {
	c, err := NewWithOptions(Options{MaxRetries: 1})
	if err != nil {
		panic(err) // The built-in endpoint and defaults are valid.
	}
	return c
}

// NewWithOptions constructs a client. BaseURL can point to a local fake OSV
// service in tests. An empty BaseURL selects the production OSV endpoint.
func NewWithOptions(options Options) (*Client, error) {
	base := options.BaseURL
	if base == "" {
		base = endpoint
	}
	parsed, err := url.ParseRequestURI(base)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid OSV base URL %q", base)
	}
	if options.AttemptTimeout < 0 || options.OperationTimeout < 0 || options.RetryDelay < 0 || options.MaxRetries < 0 {
		return nil, errors.New("OSV timeouts, retry delay, and retry count must not be negative")
	}
	if options.AttemptTimeout == 0 {
		options.AttemptTimeout = defaultAttempt
	}
	if options.OperationTimeout == 0 {
		options.OperationTimeout = defaultOperation
	}
	if options.RetryDelay == 0 {
		options.RetryDelay = defaultRetryDelay
	}
	return &Client{
		http:             &http.Client{},
		base:             strings.TrimRight(base, "/"),
		attemptTimeout:   options.AttemptTimeout,
		operationTimeout: options.OperationTimeout,
		retryDelay:       options.RetryDelay,
		maxRetries:       options.MaxRetries,
	}, nil
}

func (c *Client) QueryBatch(ctx context.Context, packages []core.Package) ([]core.Match, []core.Unchecked, error) {
	queries := make([]map[string]any, 0, len(packages))
	for _, p := range packages {
		queries = append(queries, map[string]any{"package": map[string]string{"name": p.Name, "ecosystem": p.Ecosystem}, "version": p.Version})
	}
	body, err := json.Marshal(map[string]any{"queries": queries})
	if err != nil {
		return nil, nil, unavailable(err)
	}
	response, err := c.request(ctx, http.MethodPost, "/querybatch", body)
	if err != nil {
		return nil, nil, err
	}
	var result struct {
		Results json.RawMessage `json:"results"`
	}
	if err = decodeJSON(response, &result); err != nil {
		return nil, nil, unavailable(contractError("decode querybatch response: %v", err))
	}
	if len(result.Results) == 0 || bytes.Equal(bytes.TrimSpace(result.Results), []byte("null")) {
		return nil, nil, unavailable(contractError("querybatch response is missing results"))
	}
	var results []*struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
	}
	if err = json.Unmarshal(result.Results, &results); err != nil {
		return nil, nil, unavailable(contractError("decode querybatch results: %v", err))
	}
	if len(results) != len(packages) {
		return nil, nil, unavailable(contractError("querybatch returned %d results for %d queries", len(results), len(packages)))
	}
	matches := make([]core.Match, 0)
	for i, r := range results {
		if r == nil {
			return nil, nil, unavailable(contractError("querybatch returned a null result"))
		}
		if len(r.Vulns) == 0 {
			continue
		}
		match := core.Match{Package: packages[i]}
		for _, vuln := range r.Vulns {
			if vuln.ID == "" {
				return nil, nil, unavailable(contractError("querybatch returned a vulnerability without an id"))
			}
			match.VulnIDs = append(match.VulnIDs, vuln.ID)
		}
		matches = append(matches, match)
	}
	return matches, nil, nil
}

func (c *Client) GetVuln(ctx context.Context, id string, p core.Package) (core.Vuln, error) {
	response, err := c.request(ctx, http.MethodGet, "/vulns/"+url.PathEscape(id), nil)
	if err != nil {
		return core.Vuln{}, err
	}
	var v struct {
		ID       string   `json:"id"`
		Aliases  []string `json:"aliases"`
		Summary  string   `json:"summary"`
		Details  string   `json:"details"`
		Severity []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		} `json:"severity"`
		Affected []struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
			Ranges []struct {
				Events []map[string]string `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
	}
	if err = decodeJSON(response, &v); err != nil {
		return core.Vuln{}, unavailable(contractError("decode vulnerability response: %v", err))
	}
	if v.ID == "" || v.ID != id {
		return core.Vuln{}, unavailable(contractError("vulnerability response id does not match request"))
	}
	summary := v.Summary
	if summary == "" {
		summary = v.Details
	}
	severity, score, vector := "UNKNOWN", 0.0, ""
	for _, s := range v.Severity {
		if strings.Contains(strings.ToUpper(s.Type), "CVSS") {
			vector = s.Score
			if parsed, parseErr := strconv.ParseFloat(s.Score, 64); parseErr == nil {
				score = parsed
				if score >= 9 {
					severity = "CRITICAL"
				} else if score >= 7 {
					severity = "HIGH"
				} else if score >= 4 {
					severity = "MEDIUM"
				} else if score > 0 {
					severity = "LOW"
				}
			}
		}
	}
	fixed := ""
	for _, affected := range v.Affected {
		if affected.Package.Name != p.Name {
			continue
		}
		for _, affectedRange := range affected.Ranges {
			for _, event := range affectedRange.Events {
				if version := event["fixed"]; version != "" {
					fixed = version
				}
			}
		}
	}
	cve := ""
	for _, alias := range v.Aliases {
		if strings.HasPrefix(alias, "CVE-") {
			cve = alias
			break
		}
	}
	return core.Vuln{ID: v.ID, CVE: cve, Summary: summary, Severity: severity, CVSSScore: score, CVSSVector: vector, FixedVersion: fixed}, nil
}

func (c *Client) request(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	if ctx == nil {
		return nil, unavailable(errors.New("request context is required"))
	}
	operationCtx, cancelOperation := context.WithTimeout(ctx, c.operationTimeout)
	defer cancelOperation()
	var lastErr error

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if err := operationCtx.Err(); err != nil {
			return nil, unavailable(err)
		}
		attemptCtx, cancelAttempt := context.WithTimeout(operationCtx, c.attemptTimeout)
		request, err := http.NewRequestWithContext(attemptCtx, method, c.base+path, bytes.NewReader(body))
		if err != nil {
			cancelAttempt()
			return nil, unavailable(err)
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		response, requestErr := c.http.Do(request)
		if requestErr != nil {
			attemptErr := attemptCtx.Err()
			cancelAttempt()
			if operationCtx.Err() != nil {
				return nil, unavailable(operationCtx.Err())
			}
			lastErr = requestErr
			if attempt == c.maxRetries || !retryableTransportError(requestErr) && !errors.Is(attemptErr, context.DeadlineExceeded) {
				return nil, unavailable(lastErr)
			}
			if !wait(operationCtx, c.retryDelay) {
				return nil, unavailable(operationCtx.Err())
			}
			continue
		}

		responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
		attemptErr := attemptCtx.Err()
		_ = response.Body.Close()
		cancelAttempt()
		if readErr != nil {
			if operationCtx.Err() != nil {
				return nil, unavailable(operationCtx.Err())
			}
			lastErr = readErr
			if attempt == c.maxRetries || !retryableTransportError(readErr) && !errors.Is(attemptErr, context.DeadlineExceeded) {
				return nil, unavailable(lastErr)
			}
			if !wait(operationCtx, c.retryDelay) {
				return nil, unavailable(operationCtx.Err())
			}
			continue
		}
		if len(responseBody) > maxResponseBytes {
			return nil, unavailable(contractError("OSV response exceeded %d bytes", maxResponseBytes))
		}
		if response.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("OSV returned HTTP %d", response.StatusCode)
			if attempt == c.maxRetries || !retryableStatus(response.StatusCode) {
				return nil, unavailable(lastErr)
			}
			if !wait(operationCtx, c.retryDelay) {
				return nil, unavailable(operationCtx.Err())
			}
			continue
		}
		mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
		if mediaErr != nil || mediaType != "application/json" {
			return nil, unavailable(contractError("OSV response Content-Type must be application/json"))
		}
		return responseBody, nil
	}
	return nil, unavailable(lastErr)
}

func decodeJSON(body []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("response contains multiple JSON values")
		}
		return err
	}
	return nil
}

func retryableStatus(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500 && status <= 599
}

func retryableTransportError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var networkErr net.Error
	return errors.As(err, &networkErr) && networkErr.Timeout()
}

func wait(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

type responseContractError struct{ message string }

func (e responseContractError) Error() string { return e.message }

func contractError(format string, args ...any) error {
	return responseContractError{message: fmt.Sprintf(format, args...)}
}

func unavailable(cause error) error {
	return &core.ToolError{
		Code:    core.CodeSourceUnavailable,
		Message: "OSV request failed or returned an invalid response",
		Err:     cause,
	}
}
