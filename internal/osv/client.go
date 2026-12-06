package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/AIProgramIngeneering2026/team-finir/internal/core"
)

const endpoint = "https://api.osv.dev/v1"

type Client struct {
	http *http.Client
	base string
}

func New() *Client { return &Client{http: &http.Client{Timeout: 15 * time.Second}, base: endpoint} }
func (c *Client) QueryBatch(ctx context.Context, packages []core.Package) ([]core.Match, []core.Unchecked, error) {
	queries := make([]map[string]any, 0, len(packages))
	for _, p := range packages {
		queries = append(queries, map[string]any{"package": map[string]string{"name": p.Name, "ecosystem": p.Ecosystem}, "version": p.Version})
	}
	body, e := json.Marshal(map[string]any{"queries": queries})
	if e != nil {
		return nil, nil, e
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/querybatch", bytes.NewReader(body))
	if e != nil {
		return nil, nil, e
	}
	req.Header.Set("Content-Type", "application/json")
	resp, e := c.http.Do(req)
	if e != nil {
		return nil, nil, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("OSV returned status %d", resp.StatusCode)
	}
	var result struct {
		Results []struct {
			Vulns []struct {
				ID string `json:"id"`
			} `json:"vulns"`
		} `json:"results"`
	}
	if e = json.NewDecoder(resp.Body).Decode(&result); e != nil {
		return nil, nil, e
	}
	matches := make([]core.Match, 0)
	for i, r := range result.Results {
		if i >= len(packages) {
			break
		}
		if len(r.Vulns) > 0 {
			m := core.Match{Package: packages[i]}
			for _, v := range r.Vulns {
				m.VulnIDs = append(m.VulnIDs, v.ID)
			}
			matches = append(matches, m)
		}
	}
	return matches, nil, nil
}
func (c *Client) GetVuln(ctx context.Context, id string, p core.Package) (core.Vuln, error) {
	u := c.base + "/vulns/" + url.PathEscape(id)
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if e != nil {
		return core.Vuln{}, e
	}
	resp, e := c.http.Do(req)
	if e != nil {
		return core.Vuln{}, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return core.Vuln{}, fmt.Errorf("OSV returned status %d", resp.StatusCode)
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
	if e = json.NewDecoder(resp.Body).Decode(&v); e != nil {
		return core.Vuln{}, e
	}
	summary := v.Summary
	if summary == "" {
		summary = v.Details
	}
	severity, score, vector := "UNKNOWN", 0.0, ""
	for _, s := range v.Severity {
		if strings.Contains(strings.ToUpper(s.Type), "CVSS") {
			vector = s.Score
			fmt.Sscanf(s.Score, "%f", &score)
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
	fixed := ""
	for _, a := range v.Affected {
		if a.Package.Name != p.Name {
			continue
		}
		for _, rg := range a.Ranges {
			for _, ev := range rg.Events {
				if x := ev["fixed"]; x != "" {
					fixed = x
				}
			}
		}
	}
	cve := ""
	for _, a := range v.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			cve = a
			break
		}
	}
	return core.Vuln{ID: v.ID, CVE: cve, Summary: summary, Severity: severity, CVSSScore: score, CVSSVector: vector, FixedVersion: fixed}, nil
}
