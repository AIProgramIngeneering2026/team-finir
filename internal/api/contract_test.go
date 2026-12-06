package api

import (
	"os"
	"reflect"
	"sort"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestHTTPRoutesMatchOpenAPI(t *testing.T) {
	body, e := os.ReadFile("../../docs/api/openapi.yaml")
	if e != nil {
		t.Fatal(e)
	}
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if e = yaml.Unmarshal(body, &doc); e != nil {
		t.Fatal(e)
	}
	server := New(nil, nil)
	actual := map[string][]string{}
	for _, route := range server.routes() {
		actual[route.Path] = append(actual[route.Path], route.Method)
	}
	want := map[string][]string{}
	for path, ops := range doc.Paths {
		for method := range ops {
			if method == "parameters" {
				continue
			}
			want[path] = append(want[path], map[string]string{"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH"}[method])
		}
	}
	for _, m := range actual {
		sort.Strings(m)
	}
	for _, m := range want {
		sort.Strings(m)
	}
	if !reflect.DeepEqual(actual, want) {
		t.Fatalf("registered HTTP routes differ from OpenAPI\ncode: %#v\ncontract: %#v", actual, want)
	}
}

func TestOpenAPIResponsesMatchImplementedStatusContract(t *testing.T) {
	body, e := os.ReadFile("../../docs/api/openapi.yaml")
	if e != nil {
		t.Fatal(e)
	}
	var doc struct {
		Paths      map[string]map[string]map[string]any `yaml:"paths"`
		Components struct {
			Responses map[string]map[string]any `yaml:"responses"`
		} `yaml:"components"`
	}
	if e = yaml.Unmarshal(body, &doc); e != nil {
		t.Fatal(e)
	}
	want := map[string][]string{
		"post /v1/scans":             {"200", "202", "400", "405", "413", "422", "500"},
		"get /v1/scans":              {"200", "400", "405", "500"},
		"get /v1/scans/{id}":         {"200", "404", "405", "500"},
		"post /v1/scans/{id}/cancel": {"202", "404", "405", "409", "500"},
		"get /healthz":               {"200", "405"},
		"get /readyz":                {"200", "405", "503"},
	}
	for path, operations := range doc.Paths {
		for method, operation := range operations {
			responses, ok := operation["responses"].(map[string]any)
			if !ok {
				t.Fatalf("%s %s has no responses", method, path)
			}
			actual := make([]string, 0, len(responses))
			for code := range responses {
				actual = append(actual, code)
			}
			sort.Strings(actual)
			key := method + " " + path
			expected, ok := want[key]
			if !ok {
				t.Fatalf("unexpected OpenAPI operation %s", key)
			}
			sort.Strings(expected)
			if !reflect.DeepEqual(actual, expected) {
				t.Fatalf("response codes for %s: got %v, want %v", key, actual, expected)
			}
		}
	}
	methodNotAllowed, ok := doc.Components.Responses["MethodNotAllowed"]
	if !ok {
		t.Fatal("OpenAPI is missing MethodNotAllowed response")
	}
	headers, ok := methodNotAllowed["headers"].(map[string]any)
	if !ok {
		t.Fatal("MethodNotAllowed response must document the Allow header")
	}
	if _, ok = headers["Allow"]; !ok {
		t.Fatal("MethodNotAllowed response does not document the Allow header")
	}
}
