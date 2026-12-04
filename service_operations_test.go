package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManagementOperationRequiresSingleUseConfirmation(t *testing.T) {
	useEphemeralKey(t)
	serverID := strings.Repeat("a", 32)
	store := &configStore{path: filepath.Join(t.TempDir(), "config.json")}
	if err := store.change(func(settings *localConfig) error {
		settings.Servers = []serverRecord{{ID: serverID, Name: "fixture", Address: "fixture.example", Port: 22, User: "operator", AccessMode: "operations"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	operations := &operationStore{entries: make(map[string]pendingOperation)}
	prepared := prepareOperationHandler(store, operations)
	changes := serverActionHandler(store, nil)
	var executions int
	confirmed := executeOperationHandler(store, operations, func(_ context.Context, server serverRecord, operation serverOperation, stdout, _ io.Writer, _ func(operationEvent) error) error {
		executions++
		if server.ID != serverID || operation.Command != "systemctl restart nginx.service" {
			t.Fatal("execution did not match the confirmation")
		}
		_, err := io.WriteString(stdout, "confirmed")
		return err
	})
	post := func(handler http.Handler, path string, payload any) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, localAPIRequest(http.MethodPost, path, payload))
		return response
	}
	preparePath := "/api/servers/operation/prepare"
	executePath := "/api/servers/operation/execute"
	operation := map[string]any{"server_id": serverID, "command": "systemctl restart nginx.service"}
	prepare := func() string {
		t.Helper()
		response := post(prepared, preparePath, operation)
		var payload struct {
			ID      string `json:"operation_id"`
			User    string `json:"user"`
			Command string `json:"command"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &payload) != nil || payload.ID == "" {
			t.Fatalf("could not prepare operation: %d %s", response.Code, response.Body.String())
		}
		if payload.User != "operator" || payload.Command != "systemctl restart nginx.service" {
			t.Fatalf("unexpected operation preview: %+v", payload)
		}
		return payload.ID
	}
	execute := func(identifier string) int {
		return post(confirmed, executePath, map[string]string{"operation_id": identifier}).Code
	}
	if code := execute(strings.Repeat("b", 32)); code != http.StatusGone {
		t.Fatalf("execution without preparation returned %d", code)
	}
	for _, command := range []string{"systemctl restart nginx.service", "sudo -n systemctl restart nginx.service", "apt-get install -y nginx", "sudo -n sed -i 's/old/new/' /etc/example.conf"} {
		if response := post(prepared, preparePath, map[string]any{"server_id": serverID, "command": command}); response.Code != http.StatusOK {
			t.Fatalf("authorized account command %q rejected: %d %s", command, response.Code, response.Body.String())
		}
	}
	identifier := prepare()
	if executions != 0 {
		t.Fatal("preparing executed a command")
	}
	if code := execute(identifier); code != http.StatusOK || executions != 1 {
		t.Fatalf("confirmation returned %d after %d executions", code, executions)
	}
	result := post(confirmed, executePath, map[string]string{"operation_id": identifier})
	if result.Code != http.StatusGone {
		t.Fatalf("confirmation replay returned %d", result.Code)
	}
	if code := execute(identifier); code != http.StatusGone || executions != 1 {
		t.Fatalf("replayed confirmation returned %d after %d executions", code, executions)
	}
	identifier = prepare()
	pending := operations.entries[identifier]
	pending.created = time.Now().Add(-6 * time.Minute)
	operations.entries[identifier] = pending
	if code := execute(identifier); code != http.StatusGone || executions != 1 {
		t.Fatalf("expired confirmation returned %d after %d executions", code, executions)
	}
	identifier = prepare()
	previousPermission := prepare()
	path := "/api/servers/" + serverID + "/permission"
	if response := post(changes, path, map[string]string{"access_mode": "read_only"}); response.Code != http.StatusNoContent {
		t.Fatalf("switching to read-only returned %d", response.Code)
	}
	if code := execute(identifier); code != http.StatusGone || executions != 1 {
		t.Fatalf("revoked confirmation returned %d after %d executions", code, executions)
	}
	if response := post(prepared, preparePath, operation); response.Code != http.StatusForbidden {
		t.Fatalf("read-only preparation returned %d", response.Code)
	}
	if response := post(changes, path, map[string]string{"access_mode": "operations"}); response.Code != http.StatusNoContent {
		t.Fatalf("restoring operations permission returned %d", response.Code)
	}
	if code := execute(previousPermission); code != http.StatusGone || executions != 1 {
		t.Fatalf("old confirmation returned %d after restoring permission", code)
	}
}

func TestOperationCommandPassesThroughRemoteShellCommands(t *testing.T) {
	valid := []string{"systemctl restart nginx.service", "mkdir -p /opt/veilbridge/data", "apt-get install -y nginx", "sudo -n sed -i 's/old/new/' /etc/example.conf", "git status --short", "printf ok > /tmp/operation-check", "systemctl restart nginx.service && systemctl status nginx.service"}
	for _, candidate := range valid {
		if command, err := (serverOperation{Command: candidate}).command(); err != nil || command != candidate {
			t.Errorf("%q produced %q, %v", candidate, command, err)
		}
	}
	for _, candidate := range []string{"", strings.Repeat("x", 8193), "id\x00whoami"} {
		if _, err := (serverOperation{Command: candidate}).command(); err == nil {
			t.Errorf("invalid command %q unexpectedly accepted", candidate)
		}
	}
}
