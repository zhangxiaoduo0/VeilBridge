package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
)

func useEphemeralKey(t *testing.T) {
	t.Helper()
	previous := dataKeyLoader
	dataKeyLoader = func() (configSealer, error) {
		return newKeySealer(make([]byte, dataKeyLength))
	}
	t.Cleanup(func() { dataKeyLoader = previous })
}

func TestConfigAtRestIsEncrypted(t *testing.T) {
	useEphemeralKey(t)
	path := t.TempDir() + "/config.json"
	store := &configStore{path: path}
	server := serverRecord{ID: "0123456789abcdef0123456789abcdef", Name: "hidden-name", Address: "hidden.example", Port: 22, User: "operator", AuthMethod: "password", AccessMode: "operations"}
	if err := store.change(func(config *localConfig) error {
		config.Servers = append(config.Servers, server)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.setCredential(server.ID, sshLoginInput{Password: "at-rest-password"}); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"at-rest-password", "hidden-name", "hidden.example", "operator"} {
		if containsString(string(contents), forbidden) {
			t.Fatalf("plaintext %q written to disk", forbidden)
		}
	}
	reopened := &configStore{path: path}
	loaded, err := reopened.load()
	if err != nil || len(loaded.Servers) != 1 {
		t.Fatalf("cannot reopen encrypted config: %v", err)
	}
	if loaded.Servers[0].credential.secret.Password != "at-rest-password" {
		t.Fatal("credential not restored from encrypted config")
	}
	if info, err := os.Stat(path); err != nil || info.IsDir() {
		t.Fatalf("encrypted config must be a regular file: %v", err)
	}
}

func TestLocalConfigRecoveryWithSystemKeyring(t *testing.T) {
	configPath := os.Getenv("VEILBRIDGE_TEST_LOCAL_CONFIG")
	if configPath == "" {
		t.Skip("set VEILBRIDGE_TEST_LOCAL_CONFIG to verify an existing encrypted configuration")
	}
	if info, err := os.Stat(configPath); err != nil {
		t.Fatalf("locate existing configuration: %v", err)
	} else if !info.Mode().IsRegular() {
		t.Fatal("existing configuration must be a regular file")
	}
	encoded, err := keyring.Get(keyringService, keyringAccount)
	if err != nil {
		t.Fatalf("read existing system data key: %v", err)
	}
	key, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode existing system data key: %v", err)
	}
	sealer, err := newKeySealer(key)
	if err != nil {
		t.Fatal(err)
	}
	store := &configStore{path: configPath, sealer: sealer}
	settings, err := store.load()
	if err != nil {
		t.Fatalf("read existing local configuration: %v", err)
	}
	handler := applicationHandler("", configPath, nil, nil)
	for _, route := range []string{"/", "/api/servers"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, localAPIRequest(http.MethodGet, route, nil))
		if response.Code != http.StatusOK {
			t.Errorf("%s returned HTTP %d", route, response.Code)
		}
	}
	sessions := &conversationStore{config: store}
	sessionCount := 0
	for _, server := range settings.Servers {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, localAPIRequest(http.MethodGet, "/chat?server="+server.ID, nil))
		if response.Code != http.StatusOK {
			t.Errorf("chat page returned HTTP %d", response.Code)
		}
		entries, err := os.ReadDir(filepath.Join(filepath.Dir(configPath), "conversations", server.ID))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			identifier := strings.TrimSuffix(entry.Name(), ".json")
			if entry.IsDir() || !serverIDPattern.MatchString(identifier) {
				continue
			}
			if _, err := sessions.read(server.ID, identifier); err != nil {
				t.Errorf("restore existing conversation: %v", err)
			} else {
				sessionCount++
			}
		}
	}
	t.Logf("existing encrypted configuration recovered with %d servers and %d sessions", len(settings.Servers), sessionCount)
}

func TestLocalServerRejectsDifferentUserDataKey(t *testing.T) {
	useEphemeralKey(t)
	configPath := filepath.Join(t.TempDir(), "config.json")
	store := &configStore{path: configPath}
	if err := store.change(func(settings *localConfig) error {
		settings.Model.Model = "private-model-fixture"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	dataKeyLoader = func() (configSealer, error) {
		return newKeySealer(bytes.Repeat([]byte{1}, dataKeyLength))
	}
	wrongKeyStore := &configStore{path: configPath}
	if err := wrongKeyStore.migrate(); err == nil {
		t.Fatal("startup migration accepted a different user's data key")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	handler := localApplicationHandlerWithShutdown("", configPath, cancel)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, localAPIRequest(http.MethodGet, "/api/health", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unreadable config reported healthy: HTTP %d", response.Code)
	}
	var health map[string]string
	if json.Unmarshal(response.Body.Bytes(), &health) != nil || health["service"] != "veilbridge" || health["error"] != "config_unavailable" {
		t.Fatalf("health check missing config_unavailable marker: %s", response.Body.String())
	}
	for _, path := range []string{"/", "/api/servers"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, localAPIRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), "private-model-fixture") {
			t.Errorf("%s must report a configuration failure without revealing saved data: HTTP %d", path, response.Code)
		}
	}
	payload := map[string]string{}
	rejected := localAPIRequest(http.MethodPost, "/api/shutdown", payload)
	rejected.Header.Set("Origin", "https://untrusted.invalid")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, rejected)
	if response.Code != http.StatusForbidden || ctx.Err() != nil {
		t.Fatal("cross-origin shutdown accepted while configuration is unavailable")
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/shutdown", payload))
	if response.Code != http.StatusNoContent || ctx.Err() == nil {
		t.Fatal("could not shut down a service with an unreadable configuration")
	}
	after, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("startup changed existing encrypted data: %v", err)
	}
}

func TestLocalApplicationRestoresEncryptedServers(test *testing.T) {
	useEphemeralKey(test)
	configPath := filepath.Join(test.TempDir(), "config.json")
	store := &configStore{path: configPath}
	server := serverRecord{ID: strings.Repeat("a", 32), Name: "existing-server-fixture", Address: "fixture.example", User: "operator", Port: 22}
	if err := store.change(func(settings *localConfig) error {
		settings.Servers = []serverRecord{server}
		return nil
	}); err != nil {
		test.Fatal(err)
	}
	handler := localApplicationHandler("", configPath)
	for path, expected := range map[string]string{
		"/api/health":               `"service":"veilbridge"`,
		"/api/servers":              server.ID,
		"/":                         server.Name,
		"/chat?server=" + server.ID: server.Name,
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, localAPIRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			test.Errorf("%s returned HTTP %d or did not restore the expected data", path, response.Code)
		}
	}
}

func TestConfigMigrationRejectsEncryptedInvalidSettings(test *testing.T) {
	useEphemeralKey(test)
	sealer, err := dataKeyLoader()
	if err != nil {
		test.Fatal(err)
	}
	envelope, err := sealConfig(sealer, []byte(`{"servers":"not a server list"}`))
	if err != nil {
		test.Fatal(err)
	}
	contents, err := json.Marshal(envelope)
	if err != nil {
		test.Fatal(err)
	}
	configPath := filepath.Join(test.TempDir(), "config.json")
	if err := os.WriteFile(configPath, contents, 0600); err != nil {
		test.Fatal(err)
	}
	store := &configStore{path: configPath}
	if err := store.migrate(); err == nil {
		test.Error("startup accepted an encrypted configuration that the server-list API cannot read")
	}
	response := httptest.NewRecorder()
	localApplicationHandler("", configPath).ServeHTTP(response, localAPIRequest(http.MethodGet, "/api/health", nil))
	if response.Code != http.StatusServiceUnavailable {
		test.Errorf("invalid saved settings reported HTTP %d instead of an unavailable configuration", response.Code)
	}
	after, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(contents, after) {
		test.Fatalf("invalid configuration was overwritten: %v", err)
	}
}

func TestConfigMigrationValidatesEncryptedFiles(t *testing.T) {
	useEphemeralKey(t)
	for _, contents := range []string{
		`{"version":2,"nonce":"invalid","payload":"invalid"}`,
		`{"version":999,"nonce":"invalid","payload":"invalid"}`,
		`{"version":2`,
	} {
		configPath := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		wrongStore := &configStore{path: configPath}
		if err := wrongStore.migrate(); err == nil {
			t.Error("startup migration accepted a corrupt or unsupported file")
		}
		after, err := os.ReadFile(configPath)
		if err != nil || string(after) != contents {
			t.Fatalf("invalid configuration was overwritten: %v", err)
		}
	}
}

func TestPlaintextConfigIsMigrated(t *testing.T) {
	useEphemeralKey(t)
	path := t.TempDir() + "/config.json"
	legacy := `{"servers":[{"id":"0123456789abcdef0123456789abcdef","name":"legacy","address":"legacy.example","port":22,"user":"operator","access_mode":"read_only"}],"model":{"gateway":"http://127.0.0.1:3425/v1","model":"auto/deepseek-v4.1-flash-1017"}}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	store := &configStore{path: path}
	if err := store.migrate(); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || containsString(string(contents), "legacy.example") {
		t.Fatal("plaintext config was not migrated to encrypted form")
	}
	loaded, err := store.load()
	if err != nil || len(loaded.Servers) != 1 || loaded.Servers[0].Name != "legacy" {
		t.Fatalf("migration lost server data: %v", err)
	}
}

func TestRemovingServerDropsStoredCredential(t *testing.T) {
	useEphemeralKey(t)
	path := t.TempDir() + "/config.json"
	store := &configStore{path: path}
	server := serverRecord{ID: "0123456789abcdef0123456789abcdef", Name: "temp", Address: "temp.example", Port: 22, User: "operator", AuthMethod: "password", AccessMode: "operations"}
	if err := store.change(func(config *localConfig) error {
		config.Servers = append(config.Servers, server)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.setCredential(server.ID, sshLoginInput{Password: "removable"}); err != nil {
		t.Fatal(err)
	}
	if err := store.change(func(config *localConfig) error {
		config.Servers = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, exists := store.credentials[server.ID]; exists {
		t.Fatal("in-memory credential survived server removal")
	}
	if err := store.setCredential(server.ID, sshLoginInput{Password: "removable"}); err == nil {
		t.Fatal("removed server accepted a credential")
	}
}

func containsString(haystack, needle string) bool {
	return strings.Contains(haystack, needle)
}
