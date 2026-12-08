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
)

func TestCommandBlacklist(t *testing.T) {
	custom := []string{"custom-admin"}
	for _, command := range []string{
		"rm -rf /tmp/example", `sudo -n /usr/bin/\rm /tmp/example`, `printf '%s' "$(sudo 'rm' /tmp/example)"`,
		"printf ready\nsudo env LC_ALL=C /sbin/mkfs.ext4 /dev/example", "docker system prune -a", "git reset --hard", "apt-get purge nginx", "find . -delete",
		"kill -9 1", "shred /tmp/example", "truncate -s 0 /tmp/example", ": > /tmp/example", "cat /dev/null > /tmp/example", "sudo bash -c 'echo hidden'", "$UTILITY /tmp/example", "custom-admin audit",
		"> /tmp/example", "printf '' > /tmp/example", "sudo systemctl reboot",
	} {
		if err := checkCommandBlacklist(command, custom); err == nil {
			t.Errorf("expected rejection: %s", command)
		}
	}
	for _, command := range []string{
		"sudo -n apt-get install -y nginx", "systemctl restart nginx", "sudo -u app systemctl status nginx", "find /usr -name rm -print",
		"sudo -n sed -i 's/old/new/' /etc/example.conf", "printf '%s' rm", "cat <<'EOF'\nrm -rf /tmp/example\nEOF", "docker image ls", "value=$(uname -r)\nprintf '%s\\n' \"$value\"", ": > /dev/null",
	} {
		if err := checkCommandBlacklist(command, custom); err != nil {
			t.Errorf("unexpected rejection for %q: %v", command, err)
		}
	}
}

func TestCommandBlacklistUpdateInvalidatesPreview(t *testing.T) {
	useEphemeralKey(t)
	store := &configStore{path: filepath.Join(t.TempDir(), "config.json")}
	serverID := strings.Repeat("a", 32)
	if err := store.change(func(settings *localConfig) error {
		settings.Servers = []serverRecord{{ID: serverID, Name: "fixture", Address: "fixture.example", Port: 22, User: "operator", AccessMode: "operations"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	operations := &operationStore{entries: make(map[string]pendingOperation)}
	post := func(handler http.Handler, payload any) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, localAPIRequest(http.MethodPost, "/", payload))
		return response
	}
	prepare := prepareOperationHandler(store, operations)
	if response := post(prepare, serverOperationRequest{ServerID: serverID, Command: "rm /tmp/example"}); response.Code != http.StatusForbidden {
		t.Fatalf("default command returned %d", response.Code)
	}
	operation := serverOperationRequest{ServerID: serverID, Command: "custom-admin audit"}
	preview := post(prepare, operation)
	var token struct {
		ID string `json:"operation_id"`
	}
	if preview.Code != http.StatusOK || json.Unmarshal(preview.Body.Bytes(), &token) != nil || token.ID == "" {
		t.Fatalf("could not preview: %s", preview.Body.String())
	}
	if response := post(commandBlacklistHandler(store), map[string]any{"commands": []string{"custom-admin"}}); response.Code != http.StatusOK {
		t.Fatalf("could not update rules: %s", response.Body.String())
	}
	if response := post(prepare, operation); response.Code != http.StatusForbidden {
		t.Fatalf("custom command returned %d", response.Code)
	}
	confirm := executeOperationHandler(store, operations, func(context.Context, serverRecord, serverOperation, io.Writer, io.Writer, func(operationEvent) error) error {
		t.Error("blocked command reached SSH")
		return nil
	})
	if response := post(confirm, map[string]string{"operation_id": token.ID}); response.Code != http.StatusForbidden {
		t.Fatalf("old confirmation returned %d", response.Code)
	}
}
