package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditDashboard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	handler := dashboardHandler(path)
	request := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:8318/", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "等待 Cover") {
		t.Fatal("missing waiting state for absent audit log")
	}
	const fixture = "2026/11/27 00:00:00 status=200 transformed=3 duration_ms=123 categories=synthetic-marker\n" +
		"2026/11/27 00:00:01 upstream error status=429\n" +
		"2026/11/27 00:00:02 status=403 error=blocked\n" +
		"2026/11/27 00:00:03 status=500 transformed=88"
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	summary, err := summarizeAudit(path)
	if err != nil || summary.Requests != 2 || summary.Replaced != 3 || summary.Failures != 1 ||
		summary.Statuses[200] != 1 || summary.Statuses[403] != 1 || summary.P95 == nil || *summary.P95 != 123 {
		t.Fatalf("unexpected audit summary: %+v, %v", summary, err)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "123 ms") ||
		strings.Contains(response.Body.String(), "synthetic-marker") || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("dashboard failed to render aggregate-only statistics")
	}
	request.Header.Set("Origin", "https://foreign.example")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("dashboard enabled cross-origin access")
	}
	request.Host = "foreign.example:8318"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatal("dashboard accepted an unexpected Host header")
	}
}

func TestLocalAndManagerConsoleBoundaries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	store := newSnapshotStore()
	now := time.Now().UTC()
	store.add(metricSnapshot{Node: "node-01", ObservedAt: now, Requests: 4, Replaced: 2, Failures: 1}, now)
	store.add(metricSnapshot{Node: "old-node", ObservedAt: now.Add(-25 * time.Hour), Requests: 100}, now.Add(-25*time.Hour))

	manager := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8320/", nil)
	managerResponse := httptest.NewRecorder()
	manager.Host = "127.0.0.1:8320"
	managerHandler(store).ServeHTTP(managerResponse, manager)
	if managerResponse.Code != http.StatusOK || !strings.Contains(managerResponse.Body.String(), "node-01") || strings.Contains(managerResponse.Body.String(), "old-node") {
		t.Fatal("manager page did not show only fresh node snapshots")
	}
	if !strings.Contains(managerResponse.Body.String(), "仅聚合") || managerResponse.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("manager page did not communicate the aggregate boundary or CSP")
	}

	local := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8318/", nil)
	local.Host = "127.0.0.1:8318"
	localResponse := httptest.NewRecorder()
	localHandler(path, func(*http.Request) bool { return false }).ServeHTTP(localResponse, local)
	if localResponse.Code != http.StatusOK || !strings.Contains(localResponse.Body.String(), "未响应") {
		t.Fatal("local page did not show the offline Cover status")
	}

	for _, test := range []struct {
		method string
		path   string
		want   int
	}{{http.MethodPost, "/", http.StatusMethodNotAllowed}, {http.MethodGet, "/missing", http.StatusNotFound}} {
		request := httptest.NewRequest(test.method, "http://127.0.0.1:8320"+test.path, nil)
		request.Host = "127.0.0.1:8320"
		response := httptest.NewRecorder()
		managerHandler(store).ServeHTTP(response, request)
		if response.Code != test.want {
			t.Fatalf("unexpected console response: got %d, want %d", response.Code, test.want)
		}
	}
}

func TestIngestAuthenticationValidationAndBounds(t *testing.T) {
	token := strings.Repeat("t", 32)
	store := newSnapshotStore()
	handler := ingestHandler(store, token)
	now := time.Now().UTC()
	valid := metricSnapshot{Node: "node-01", ObservedAt: now, Requests: 4, Replaced: 2, Failures: 1, Statuses: map[int]int{200: 3, 403: 1}}
	body, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	request := func(payload []byte, authorization string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "http://manager/api/v1/snapshot", strings.NewReader(string(payload)))
		req.Header.Set("Authorization", authorization)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	if response := request(body, "Bearer wrong-token"); response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid token was not rejected: %d", response.Code)
	}
	if response := request(body, "Bearer "+token); response.Code != http.StatusAccepted {
		t.Fatalf("valid snapshot was not accepted: %d %s", response.Code, response.Body.String())
	}
	if got := store.list(now); len(got) != 1 || got[0].Node != "node-01" {
		t.Fatalf("unexpected stored snapshots: %+v", got)
	}
	invalid := []string{
		`{"node":"bad node","observed_at":"` + now.Format(time.RFC3339Nano) + `","requests":1,"replaced":0,"failures":0,"statuses":{}}`,
		`{"node":"node-02","observed_at":"` + now.Add(-10*time.Minute).Format(time.RFC3339Nano) + `","requests":1,"replaced":0,"failures":0,"statuses":{}}`,
		`{"node":"node-02","observed_at":"` + now.Format(time.RFC3339Nano) + `","requests":1,"replaced":0,"failures":0,"private_data":"secret","statuses":{}}`,
	}
	for _, payload := range invalid {
		if response := request([]byte(payload), "Bearer "+token); response.Code != http.StatusBadRequest {
			t.Fatalf("invalid snapshot was not rejected: %d", response.Code)
		}
	}
	if response := request(append(append([]byte(nil), body...), []byte(strings.Repeat(" ", 16<<10))...), "Bearer "+token); response.Code != http.StatusBadRequest {
		t.Fatalf("oversized request was not rejected: %d", response.Code)
	}
	wrongMethod := httptest.NewRequest(http.MethodGet, "http://manager/api/v1/snapshot", nil)
	wrongMethod.Header.Set("Authorization", "Bearer "+token)
	wrongMethodResponse := httptest.NewRecorder()
	handler.ServeHTTP(wrongMethodResponse, wrongMethod)
	if wrongMethodResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("wrong ingest method was not rejected: %d", wrongMethodResponse.Code)
	}
}

func TestReportingConfigurationValidation(t *testing.T) {
	if endpoint, err := reportEndpoint("https://manager.example/"); err != nil || endpoint != "https://manager.example/api/v1/snapshot" {
		t.Fatalf("unexpected report endpoint %q, %v", endpoint, err)
	}
	for _, origin := range []string{"http://manager.example", "https://user@manager.example", "https://manager.example/path", "https://manager.example?", "https://manager.example#", "https://manager.example/%2f", "https://manager.example?secret=value", "//manager.example"} {
		if _, err := reportEndpoint(origin); err == nil {
			t.Fatalf("unsafe manager origin was accepted: %q", origin)
		}
	}
	if !validToken(strings.Repeat("x", 32)) || validToken("short token") {
		t.Fatal("ingest token length/format validation failed")
	}
}

func TestAgentReportsOnlyAggregatesOverTLS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte("2026/12/01 00:00:00 status=200 transformed=4 duration_ms=25 categories=fixture-original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	store := newSnapshotStore()
	token := strings.Repeat("t", 32)
	handler := ingestHandler(store, token)
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil || strings.Contains(string(body), "fixture-original") || strings.Contains(string(body), token) {
			t.Error("report contained data other than aggregate metrics")
		}
		request.Body = io.NopCloser(strings.NewReader(string(body)))
		handler.ServeHTTP(writer, request)
	}))
	defer server.Close()
	endpoint, err := reportEndpoint(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := reportAudit(server.Client(), endpoint, token, "fixture-node", path); err != nil {
		t.Fatal(err)
	}
	snapshots := store.list(time.Now())
	if len(snapshots) != 1 || snapshots[0].Requests != 1 || snapshots[0].Replaced != 4 || snapshots[0].Statuses[200] != 1 || snapshots[0].P95 == nil || *snapshots[0].P95 != 25 {
		t.Fatalf("unexpected reports: %+v", snapshots)
	}
}

func TestAuditWindowRetainsFirstCompleteLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	const event = "2026/11/27 00:00:01 status=200 transformed=1\n"
	contents := "skipped\n" + event + strings.Repeat("x", auditWindow-len(event))
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	summary, err := summarizeAudit(path)
	if err != nil || !summary.Partial || summary.Requests != 1 || summary.Replaced != 1 {
		t.Fatalf("unexpected audit window summary: %+v, %v", summary, err)
	}
}
