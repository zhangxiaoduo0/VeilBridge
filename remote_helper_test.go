package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"openstudy/internal/hosthelper"
)

func TestReadOnlyHelperAgentUsesFixedSSHAndNoDockerStatus(t *testing.T) {
	for _, mode := range []string{"read_only", "operations"} {
		t.Run(mode, func(t *testing.T) {
			server := testHelperServer(t, mode)
			const script = `{"kind":"docker_networks"}`
			host := helperTestSSH(t, &server, hosthelper.Request{Kind: "docker_networks"}, "not_detected", nil)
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
					if !strings.Contains(string(body.Tools), helperToolName) {
						t.Error("helper missing from advertised tools")
					}
					fmt.Fprintf(writer, `data: {"id":"read","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"read","type":"function","function":{"name":%q,"arguments":%q}}]},"finish_reason":"tool_calls"}]}`+"\n\ndata: [DONE]\n\n", helperToolName, script)
					return
				}
				if len(body.Messages) != 4 || body.Messages[3].Role != "tool" || !strings.Contains(body.Messages[3].Content, `"status":"not_detected"`) || strings.Contains(body.Messages[3].Content, server.credential.secret.Password) {
					t.Error("unexpected response passed to Magpie")
				}
				fmt.Fprint(writer, "data: {\"id\":\"answer\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"未发现本地 Docker\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
			}))
			defer gateway.Close()
			err := runDiagnosticAgent(context.Background(), gateway.URL+"/v1", "fixture", "查 Docker 网络", nil, server,
				func(context.Context, serverRecord, string) (string, error) {
					t.Fatal("unexpected fixed collector")
					return "", nil
				}, func(string, string) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			if err := <-host; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestReadOnlyHelperRejectsOperationsAndUninstalledServer(t *testing.T) {
	server := testHelperServer(t, "operations")
	for _, input := range []string{`{"kind":"probe"}`, `{"kind":"docker_prune"}`, `{"kind":"docker_resources","command":"whoami"}`, `{"kind":"storage","host":"other"}`, `{"kind":"service","unit":"--fail.service"}`, `{"kind":"services","unit":"unused.service"}`} {
		if _, _, valid := parseAgentDiagnostic(server, helperToolName, input); valid {
			t.Fatalf("invalid helper request accepted: %s", input)
		}
	}
	if _, _, valid := parseAgentDiagnostic(server, helperToolName, `{"kind":"storage"}`); !valid {
		t.Fatal("storage diagnostics rejected")
	}
	server.helperHash = ""
	if _, _, valid := parseAgentDiagnostic(server, helperToolName, `{"kind":"storage"}`); valid {
		t.Fatal("helper advertised before deployment")
	}
}

func TestAgentAcceptsEvidencePipelinesAndFixedServiceStatus(t *testing.T) {
	server := testHelperServer(t, "read_only")
	for _, fixture := range []struct {
		name, arguments string
		valid           bool
	}{
		{"query_ssh_auth_evidence", `{"script":"grep Failed ssh_auth.tsv | awk '{print $NF}' | sort | uniq -c"}`, true},
		{"query_ssh_auth_evidence", `{"script":"cat ssh_auth.tsv","path":"/etc/shadow"}`, false},
		{"query_ssh_auth_evidence", `{"script":"sort ssh_auth.tsv","archive":true}`, false},
		{hostQueryToolName, `{"script":"du -xhd1 /var | sort -h"}`, true},
		{hostQueryToolName, `{"script":"du -xhd1 /var","path":"/var"}`, false},
		{hostQueryToolName, `{"script":"du -xhd1 /var","include_evidence":true}`, false},
		{diskQueryToolName, `{"action":"usage","path":"/srv"}`, true},
		{diskQueryToolName, `{"action":"usage","path":"/srv","disk_sudo":true}`, false},
		{diskQueryToolName, `{"action":"usage","path":"/srv","script":"id"}`, false},
		{diskQueryToolName, `{"action":"process_tree","pid":123}`, true},
		{diskQueryToolName, `{"action":"process_tree","pid":123,"path":"/srv"}`, false},
		{helperToolName, `{"kind":"host_query","script":"ls"}`, false},
		{helperToolName, `{"kind":"process","pid":123}`, true},
		{helperToolName, `{"kind":"process","pid":-1}`, false},
		{helperToolName, `{"kind":"deleted_files"}`, true},
		{helperToolName, `{"kind":"deleted_files","pid":123}`, false},
		{helperToolName, `{"kind":"fail2ban_status","jail":"sshd"}`, true},
		{helperToolName, `{"kind":"fail2ban_status","jail":"--version"}`, false},
		{helperToolName, `{"kind":"fail2ban_status","jail":"sshd","socket":"/tmp/other.sock"}`, false},
		{helperToolName, `{"kind":"docker_resources"}`, true},
	} {
		if _, _, valid := parseAgentDiagnostic(server, fixture.name, fixture.arguments); valid != fixture.valid {
			t.Errorf("%s %s: accepted=%v, want %v", fixture.name, fixture.arguments, valid, fixture.valid)
		}
	}
}

func TestHostQueryAgentUsesFixedHelperInBothModes(t *testing.T) {
	const script = `du -xhd1 /srv | sort -h`
	for _, mode := range []string{"read_only", "operations"} {
		t.Run(mode, func(t *testing.T) {
			server := testHelperServer(t, mode)
			host := helperTestSSH(t, &server, hosthelper.Request{Kind: "host_query", Script: script}, "ok",
				json.RawMessage(`{"exit_code":0,"output":"4M /srv/fixture-project","output_truncated":false}`))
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
					if !strings.Contains(string(body.Tools), hostQueryToolName) || !strings.Contains(body.Messages[0].Content, "逐层下钻") ||
						strings.Contains(body.Messages[0].Content, "query_host_diagnostics") {
						t.Error("filesystem tool and multi-step guidance were not sent to Magpie")
					}
					fmt.Fprintf(writer, `data: {"id":"query","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"read","type":"function","function":{"name":%q,"arguments":%q}}]},"finish_reason":"tool_calls"}]}`+"\n\ndata: [DONE]\n\n", hostQueryToolName, `{"script":"`+script+`"}`)
					return
				}
				if len(body.Messages) != 4 || body.Messages[3].ToolCallID != "read" || !strings.Contains(body.Messages[3].Content, "4M /srv/fixture-project") {
					t.Error("filesystem result was not sent through Magpie")
				}
				fmt.Fprint(writer, `data: {"id":"answer","choices":[{"index":0,"delta":{"content":"项目目录占用 4M。"},"finish_reason":"stop"}]}`+"\n\ndata: [DONE]\n\n")
			}))
			defer gateway.Close()
			var answer strings.Builder
			err := runDiagnosticAgent(context.Background(), gateway.URL+"/v1", "fixture", "下钻 /srv", nil, server,
				func(context.Context, serverRecord, string) (string, error) {
					t.Fatal("unexpected direct SSH collector")
					return "", nil
				}, func(kind, text string) error {
					if kind == "delta" {
						answer.WriteString(text)
					}
					return nil
				})
			if err != nil || answer.String() != "项目目录占用 4M。" {
				t.Fatalf("unexpected agent answer: %s (%v)", answer.String(), err)
			}
			if err := <-host; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDiskAgentUsesPreviousEvidenceToDescend(t *testing.T) {
	for _, mode := range []string{"read_only", "operations"} {
		t.Run(mode, func(t *testing.T) {
			server := testHelperServer(t, mode)
			steps := []struct {
				query  hosthelper.DiskQuery
				status string
				report json.RawMessage
				want   string
			}{
				{hosthelper.DiskQuery{Action: "filesystem", Path: "/"}, "ok", json.RawMessage(`{"used_bytes":23000000}`), `"used_bytes":23000000`},
				{hosthelper.DiskQuery{Action: "usage", Path: "/"}, "ok", json.RawMessage(`{"largest_children":[{"path":"/srv","allocated_bytes":9000000}]}`), `"path":"/srv"`},
				{hosthelper.DiskQuery{Action: "usage", Path: "/srv"}, "permission_denied", json.RawMessage(`{"reason":"当前账户无权读取目标路径"}`), `"status":"permission_denied"`},
			}
			requests := make([]helperSSHFixture, 0, len(steps))
			for _, step := range steps {
				requests = append(requests, helperSSHFixture{input: hosthelper.Request{Kind: "disk_evidence", Disk: &step.query}, status: step.status, data: step.report})
			}
			finished := helperTestSSHRequests(t, &server, requests...)
			gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				var body struct {
					Messages []agentMessage  `json:"messages"`
					Tools    json.RawMessage `json:"tools"`
				}
				if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
					t.Error(err)
					return
				}
				round := (len(body.Messages) - 2) / 2
				if len(body.Messages) < 2 || len(body.Messages) != 2+2*round || round > len(steps) || !strings.Contains(string(body.Tools), diskQueryToolName) ||
					!strings.Contains(body.Messages[0].Content, "优先用 query_disk_evidence") {
					t.Error("missing typed disk tool or unexpected conversation")
					return
				}
				if round > 0 {
					previous := body.Messages[len(body.Messages)-1]
					if previous.ToolCallID != fmt.Sprint(round) || !strings.Contains(previous.Content, steps[round-1].want) || strings.Contains(previous.Content, server.credential.secret.Password) {
						t.Error("disk evidence was missing or contained a credential")
					}
				}
				writer.Header().Set("Content-Type", "text/event-stream")
				if round == len(steps) {
					fmt.Fprint(writer, `data: {"id":"answer","choices":[{"index":0,"delta":{"content":"已测到根分区用量；/srv 明细受权限限制。"},"finish_reason":"stop"}]}`+"\n\ndata: [DONE]\n\n")
					return
				}
				arguments, _ := json.Marshal(steps[round].query)
				fmt.Fprintf(writer, `data: {"id":"query","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":%q,"type":"function","function":{"name":%q,"arguments":%q}}]},"finish_reason":"tool_calls"}]}`+"\n\ndata: [DONE]\n\n", fmt.Sprint(round+1), diskQueryToolName, arguments)
			}))
			defer gateway.Close()
			var answer strings.Builder
			err := runDiagnosticAgent(context.Background(), gateway.URL+"/v1", "fixture", "实测磁盘", nil, server,
				func(context.Context, serverRecord, string) (string, error) {
					t.Fatal("unexpected direct SSH collector")
					return "", nil
				}, func(kind, text string) error {
					if kind == "delta" {
						answer.WriteString(text)
					}
					return nil
				})
			if err != nil || !strings.Contains(answer.String(), "/srv 明细受权限限制") {
				t.Fatalf("unexpected answer: %q (%v)", answer.String(), err)
			}
			if err := <-finished; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHelperDeploymentNeedsLocalRouteAndPinnedHost(t *testing.T) {
	useEphemeralKey(t)
	server := testHelperServer(t, "read_only")
	server.HostFingerprint, server.helperHash = "", ""
	store := &configStore{path: filepath.Join(t.TempDir(), "config.json")}
	if err := store.change(func(config *localConfig) error { config.Servers = []serverRecord{server}; return nil }); err != nil {
		t.Fatal(err)
	}
	handler := serverActionHandler(store, nil)
	apiPath := "/api/servers/" + server.ID + "/helper"
	for _, fixture := range []struct {
		origin string
		input  any
		code   int
	}{
		{"https://cross-origin.invalid", struct{}{}, http.StatusForbidden},
		{"https://127.0.0.1:8318", map[string]string{"binary": "user-generated"}, http.StatusBadRequest},
		{"https://127.0.0.1:8318", struct{}{}, http.StatusBadGateway},
	} {
		request := localAPIRequest(http.MethodPost, apiPath, fixture.input)
		request.Header.Set("Origin", fixture.origin)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != fixture.code {
			t.Fatalf("deployment returned %d, want %d", response.Code, fixture.code)
		}
	}
	configuration, err := store.load()
	if err != nil || len(configuration.Servers) != 1 || configuration.Servers[0].HelperInstalled() {
		t.Fatal("failed deployment changed the host registration")
	}
}

func testHelperServer(t *testing.T, mode string) serverRecord {
	t.Helper()
	credential, err := (sshLoginInput{Password: "fixture-ssh-password"}).credential("password")
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := "SHA256:" + strings.Repeat("A", 43)
	return serverRecord{ID: strings.Repeat("a", 32), Name: "fixture", Address: "127.0.0.1", Port: 22, User: "operator",
		AuthMethod: "password", AccessMode: mode, HostFingerprint: fingerprint, helperHash: strings.Repeat("b", 64), credential: credential}
}

func helperTestSSH(t *testing.T, server *serverRecord, input hosthelper.Request, status string, data json.RawMessage, evidence ...[]byte) <-chan error {
	t.Helper()
	return helperTestSSHReport(t, server, input, status, data, 0, evidence...)
}

func helperTestSSHReport(t *testing.T, server *serverRecord, input hosthelper.Request, status string, data json.RawMessage, exit uint32, evidence ...[]byte) <-chan error {
	t.Helper()
	return helperTestSSHRequests(t, server, helperSSHFixture{input: input, status: status, data: data, exit: exit, evidence: evidence})
}

type helperSSHFixture struct {
	input    hosthelper.Request
	status   string
	data     json.RawMessage
	exit     uint32
	evidence [][]byte
}

func helperTestSSHRequests(t *testing.T, server *serverRecord, requests ...helperSSHFixture) <-chan error {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	username, password := server.User, server.credential.secret.Password
	config := &ssh.ServerConfig{PasswordCallback: func(metadata ssh.ConnMetadata, received []byte) (*ssh.Permissions, error) {
		if metadata.User() != username || string(received) != password {
			return nil, errors.New("unexpected SSH identity")
		}
		return nil, nil
	}}
	config.AddHostKey(signer)
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	command := helperExec(server.helperFilename(), server.helperHash)
	finished := make(chan error, 1)
	go func() {
		for _, fixture := range requests {
			err := serveTestSSH(listener, config, command, func(channel ssh.Channel) error {
				var received hosthelper.Request
				if hosthelper.Decode(channel, &received) != nil || !reflect.DeepEqual(received, fixture.input) {
					return errors.New("unexpected read-only request on standard input")
				}
				if fixture.exit != 0 {
					return nil
				}
				report := map[string]any{"version": 1, "kind": fixture.input.Kind, "status": fixture.status, "collected_at": "2026-12-07T00:00:00Z"}
				if fixture.data != nil {
					report["data"] = fixture.data
				}
				if len(fixture.evidence) != 0 {
					report["evidence"] = fixture.evidence[0]
				}
				return json.NewEncoder(channel).Encode(report)
			}, fixture.exit)
			if err != nil {
				finished <- err
				return
			}
		}
		finished <- nil
	}()
	address := listener.Addr().(*net.TCPAddr)
	server.Port, server.HostFingerprint = address.Port, ssh.FingerprintSHA256(signer.PublicKey())
	return finished
}

func TestOldHelperReturnsUpdatePathForDiskQuery(t *testing.T) {
	server := testHelperServer(t, "read_only")
	input := hosthelper.Request{Kind: "disk_evidence", Disk: &hosthelper.DiskQuery{Action: "usage", Path: "/var"}}
	finished := helperTestSSHReport(t, &server, input, "", nil, 2)
	result, err := collectHelper(context.Background(), server, input)
	if err == nil || !strings.Contains(err.Error(), "更新只读助手") || result != "" {
		t.Fatalf("unexpected old helper result: %s (%v)", result, err)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}

func TestHelperDeploymentLinuxSmoke(t *testing.T) {
	address := os.Getenv("VEILBRIDGE_HELPER_SMOKE_HOST")
	if address == "" {
		t.Skip("requires a disposable Linux SSH fixture")
	}
	useEphemeralKey(t)
	server := testHelperServer(t, "read_only")
	server.Address = address
	server.User = os.Getenv("VEILBRIDGE_HELPER_SMOKE_USER")
	if _, err := fmt.Sscan(os.Getenv("VEILBRIDGE_HELPER_SMOKE_PORT"), &server.Port); err != nil {
		t.Fatal(err)
	}
	server.HostFingerprint = os.Getenv("VEILBRIDGE_HELPER_SMOKE_FINGERPRINT")
	key, err := os.ReadFile(os.Getenv("VEILBRIDGE_HELPER_SMOKE_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	server.AuthMethod, server.helperHash = "key", ""
	server.credential, err = (sshLoginInput{PrivateKey: string(key)}).credential("key")
	if err != nil {
		t.Fatal(err)
	}
	store := &configStore{path: filepath.Join(t.TempDir(), "config.json")}
	if err := store.change(func(config *localConfig) error { config.Servers = []serverRecord{server}; return nil }); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	serverActionHandler(store, nil).ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/servers/"+server.ID+"/helper", struct{}{}))
	if response.Code != http.StatusNoContent {
		t.Fatalf("deploy: %d %s", response.Code, response.Body.String())
	}
	settings, err := store.load()
	if err != nil {
		t.Fatal(err)
	}
	server, _ = settings.server(server.ID)
	if !server.HelperInstalled() {
		t.Fatal("deployment was not saved")
	}
	binary, err := helperBinaries.ReadFile("helperbin/veilbridge-helper-linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(binary)
	if server.helperHash != hex.EncodeToString(hash[:]) {
		t.Fatal("remote helper digest did not match the embedded build")
	}
	for _, fixture := range []struct{ kind, status string }{{"storage", "ok"}, {"docker_storage", "not_detected"}} {
		output, err := collectHelper(context.Background(), server, hosthelper.Request{Kind: fixture.kind})
		if err != nil || !strings.Contains(output, `"status":"`+fixture.status+`"`) {
			t.Fatalf("%s: %s (%v)", fixture.kind, output, err)
		}
	}
}
