package main

import (
	"os"
	"strings"
	"testing"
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

func TestPlaintextConfigIsMigrated(t *testing.T) {
	useEphemeralKey(t)
	path := t.TempDir() + "/config.json"
	legacy := `{"servers":[{"id":"0123456789abcdef0123456789abcdef","name":"legacy","address":"legacy.example","port":22,"user":"operator","access_mode":"read_only"}],"model":{"gateway":"http://127.0.0.1:3425/v1","model":"auto/deepseek-v4.1-flash-1017"}}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	store := &configStore{path: path}
	if err := store.change(func(*localConfig) error { return nil }); err != nil {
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
