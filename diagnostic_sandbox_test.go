package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestAgentSandboxDiagnosticPermission(t *testing.T) {
	for _, fixture := range []struct {
		mode, args          string
		configured, allowed bool
	}{
		{"read_only", `{"scope":"sandbox_os"}`, true, true},
		{"operations", `{"scope":"sandbox_os"}`, true, true},
		{"read_only", `{"scope":"sandbox_os"}`, false, false},
		{"operations", `{"scope":"sandbox_os","command":"id"}`, true, false},
	} {
		server := serverRecord{ID: "fixture", AccessMode: fixture.mode}
		if fixture.configured {
			server.diagnostic = &sandboxIdentity{User: "diagnostics"}
		}
		gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			var body struct {
				Messages []agentMessage  `json:"messages"`
				Tools    json.RawMessage `json:"tools"`
			}
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
				t.Error(err)
				return
			}
			writer.Header().Set("Content-Type", "text/event-stream")
			if len(body.Messages) == 2 {
				if strings.Contains(string(body.Tools), sandboxDiagnosticScope) != fixture.configured {
					t.Error("sandbox tool advertisement did not match configuration")
				}
				fmt.Fprintf(writer, `data: {"id":"r1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"probe","type":"function","function":{"name":"read_host_diagnostics","arguments":%q}}]},"finish_reason":"tool_calls"}]}`+"\n\ndata: [DONE]\n\n", fixture.args)
				return
			}
			expected := `{"version":1,"id":"ubuntu","version_id":"24.04"}`
			if !fixture.allowed {
				expected = "该工具调用未执行"
			}
			if len(body.Messages) != 4 || body.Messages[3].Role != "tool" || !strings.Contains(body.Messages[3].Content, expected) {
				t.Error("structured result did not pass through the Magpie request")
			}
			fmt.Fprint(writer, "data: {\"id\":\"r2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Ubuntu\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
		}))
		calls := 0
		err := runDiagnosticAgent(context.Background(), gateway.URL+"/v1", "fixture", "查发行版", nil, server, func(_ context.Context, selected serverRecord, scope string) (string, error) {
			calls++
			if selected.ID != server.ID || selected.AccessMode != fixture.mode || scope != sandboxDiagnosticScope {
				t.Fatal("scope or server changed")
			}
			return `{"version":1,"id":"ubuntu","version_id":"24.04"}`, nil
		}, func(string, string) error { return nil })
		gateway.Close()
		if err != nil || (calls == 1) != fixture.allowed {
			t.Errorf("mode %s, configured %t, args %s: %d collections, error %v", fixture.mode, fixture.configured, fixture.args, calls, err)
		}
	}
}

func TestSandboxUsesSeparateSSHIdentityAndFixedCommand(t *testing.T) {
	useEphemeralKey(t)
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(privateKey, "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	privateKeyText := string(pem.EncodeToMemory(block))

	for _, fixture := range []struct {
		name, output string
		exit         uint32
	}{
		{"isolated", `{"version":1,"id":"ubuntu","version_id":"24.04"}`, 0},
		{"unavailable", "private remote error", 1},
		{"unexpected output", `{"version":1,"id":"ubuntu","version_id":"24.04","secret":"synthetic"}`, 0},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			host := &ssh.ServerConfig{PublicKeyCallback: func(metadata ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
				if metadata.User() != "diagnostics" || string(key.Marshal()) != string(signer.PublicKey().Marshal()) {
					return nil, errors.New("used the wrong diagnostic identity")
				}
				return nil, nil
			}}
			host.AddHostKey(hostSigner)
			address, finished := startTestSSH(t, host, sandboxSSHCommand, fixture.output, fixture.exit)
			server := serverRecord{ID: strings.Repeat("a", 32), Name: "fixture", Address: address.IP.String(), Port: address.Port, User: "operator", AccessMode: "operations",
				HostFingerprint: ssh.FingerprintSHA256(hostSigner.PublicKey()), AuthMethod: "password"}
			server.credential, err = (sshLoginInput{Password: "synthetic-operation-password"}).credential("password")
			if err != nil {
				t.Fatal(err)
			}
			store := &configStore{path: filepath.Join(t.TempDir(), "settings.json")}
			if err := store.change(func(config *localConfig) error { config.Servers = []serverRecord{server}; return nil }); err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			saveSandboxSettings(store, server.ID, response, localAPIRequest(http.MethodPost, "/api", map[string]any{"user": "diagnostics", "private_key": privateKeyText}))
			if response.Code != http.StatusNoContent {
				t.Fatalf("settings returned %d: %s", response.Code, response.Body.String())
			}
			contents, err := os.ReadFile(store.path)
			if err != nil || strings.Contains(string(contents), "PRIVATE KEY") || strings.Contains(string(contents), "diagnostics") {
				t.Fatalf("unencrypted settings or read failure: %v", err)
			}
			fresh := &configStore{path: store.path}
			settings, err := fresh.load()
			if err != nil {
				t.Fatal(err)
			}
			configured, _ := settings.server(server.ID)
			result, probeErr := collectLiveDiagnostics(context.Background(), configured, sandboxDiagnosticScope)
			if err := <-finished; err != nil {
				t.Fatal(err)
			}
			if fixture.name == "isolated" {
				if probeErr != nil || result != fixture.output {
					t.Fatalf("unexpected sandbox result: %s %v", result, probeErr)
				}
			} else if probeErr == nil || result != "" || strings.Contains(probeErr.Error(), "private remote error") {
				t.Fatalf("unsafe fallback or output: %q %v", result, probeErr)
			}
			public, err := json.Marshal(configured)
			if err != nil || strings.Contains(string(public), "PRIVATE KEY") || strings.Contains(string(public), "synthetic-operation-password") {
				t.Fatal("credentials exposed by server API")
			}
		})
	}
}

func TestAgentEvidenceQueryAndLiveStateThroughRestrictedSSH(t *testing.T) {
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	_, clientKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(clientKey, "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	host := &ssh.ServerConfig{PublicKeyCallback: func(metadata ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if metadata.User() != "diagnostics" || string(key.Marshal()) != string(signer.PublicKey().Marshal()) {
			return nil, errors.New("unexpected identity")
		}
		return nil, nil
	}}
	host.AddHostKey(hostSigner)
	const script = `grep -n '502' /evidence/nginx.log | head -n 5`
	const evidence = `{"version":2,"exit_code":0,"output":"502 upstream connection refused","truncated":false}`
	const liveState = `{"version":2,"exit_code":0,"output":"ActiveState=failed\nResult=exit-code","truncated":false}`
	address, finished := startTestSSHSession(t, host, sandboxQuerySSHCommand, func(channel ssh.Channel) error {
		var request diagnosticRequest
		if err := decodeJSON(channel, &request, true); err != nil {
			return err
		}
		if request != (diagnosticRequest{Kind: "query", Script: script}) {
			return errors.New("unexpected request on SSH stdin")
		}
		_, err := io.WriteString(channel, evidence)
		return err
	}, 0)
	server := serverRecord{ID: "fixture", Name: "fixture", Address: address.IP.String(), Port: address.Port, User: "operator", AccessMode: "operations",
		HostFingerprint: ssh.FingerprintSHA256(hostSigner.PublicKey()), AuthMethod: "password",
		diagnostic: &sandboxIdentity{User: "diagnostics", AllowQueries: true, Credential: storedCredential{PrivateKey: string(pem.EncodeToMemory(block))}}}
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var body struct {
			Messages []agentMessage  `json:"messages"`
			Tools    json.RawMessage `json:"tools"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		if len(body.Messages) == 2 {
			if !strings.Contains(string(body.Tools), sandboxQueryToolName) || !strings.Contains(string(body.Tools), liveStateToolName) {
				t.Error("missing read-only diagnostic tools")
			}
			args, _ := json.Marshal(map[string]string{"script": script})
			fmt.Fprintf(writer, `data: {"id":"r1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"query","type":"function","function":{"name":%q,"arguments":%q}}]},"finish_reason":"tool_calls"}]}`+"\n\ndata: [DONE]\n\n", sandboxQueryToolName, args)
			return
		}
		if len(body.Messages) != 4 || body.Messages[3].Role != "tool" || !strings.Contains(body.Messages[3].Content, evidence) {
			t.Errorf("unexpected gateway messages: %+v", body.Messages)
		}
		fmt.Fprint(writer, "data: {\"id\":\"r2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"上游连接被拒绝\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer gateway.Close()
	var output strings.Builder
	err = runDiagnosticAgent(context.Background(), gateway.URL+"/v1", "fixture", "分析 502", nil, server,
		func(context.Context, serverRecord, string) (string, error) {
			t.Fatal("unexpected use of ordinary SSH")
			return "", nil
		},
		func(kind, text string) error {
			if kind == "delta" {
				output.WriteString(text)
			}
			return nil
		})
	if err != nil || output.String() != "上游连接被拒绝" {
		t.Fatalf("unexpected response %q: %v", output.String(), err)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		output string
		status uint32
		want   string
	}{
		{liveState, 0, liveState},
		{"private remote error", 1, ""},
		{`{"version":2,"exit_code":0,"output":"data","truncated":false,"extra":"secret"}`, 0, ""},
	} {
		input := diagnosticRequest{Kind: "service", Unit: "nginx.service"}
		address, finished := startTestSSHSession(t, host, sandboxQuerySSHCommand, func(channel ssh.Channel) error {
			var received diagnosticRequest
			if err := decodeJSON(channel, &received, true); err != nil {
				return err
			}
			if received != input {
				return errors.New("incorrect live read-only request")
			}
			_, err := io.WriteString(channel, fixture.output)
			return err
		}, fixture.status)
		server.Port = address.Port
		result, err := runSandboxDiagnostic(context.Background(), server, input)
		if result != fixture.want || (err == nil) != (fixture.want != "") || (err != nil && strings.Contains(err.Error(), fixture.output)) {
			t.Fatalf("unexpected live state result: %q: %v", result, err)
		}
		if err := <-finished; err != nil {
			t.Fatal(err)
		}
	}

	for _, input := range []struct {
		tool, args string
		valid      bool
	}{
		{liveStateToolName, `{"kind":"service","unit":"nginx.service"}`, true},
		{liveStateToolName, `{"kind":"ports"}`, true},
		{liveStateToolName, `{"kind":"mounts"}`, true},
		{liveStateToolName, `{"kind":"service","unit":"nginx.service; id"}`, false},
		{liveStateToolName, `{"kind":"ports","script":"id"}`, false},
		{sandboxQueryToolName, `{"script":"id","host":"other"}`, false},
		{sandboxQueryToolName, `{"script":"id","gateway":"other"}`, false},
		{"write_host", `{"script":"id"}`, false},
	} {
		if _, _, valid := parseAgentDiagnostic(server, input.tool, input.args); valid != input.valid {
			t.Errorf("unexpected validation for %s %s", input.tool, input.args)
		}
	}
	server.diagnostic.AllowQueries = false
	if _, _, valid := parseAgentDiagnostic(server, sandboxQueryToolName, `{"script":"id"}`); valid {
		t.Fatal("legacy configuration enabled evidence queries")
	}
}
