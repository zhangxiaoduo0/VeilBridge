package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func localAPIRequest(method, path string, payload any) *http.Request {
	var body io.Reader
	if payload != nil {
		encoded, _ := json.Marshal(payload)
		body = strings.NewReader(string(encoded))
	}
	request := httptest.NewRequest(method, "https://127.0.0.1:8318"+path, body)
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", "https://127.0.0.1:8318")
	}
	return request
}

func TestLocalApplicationPagesAndCrossOriginGuards(t *testing.T) {
	useEphemeralKey(t)
	handler := applicationHandler(filepath.Join(t.TempDir(), "audit.log"), filepath.Join(t.TempDir(), "config.json"),
		func(context.Context, serverRecord) (logSummary, error) { return logSummary{}, nil },
		func(context.Context, serverRecord) error { return nil })
	request := localAPIRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "添加服务器") || !strings.Contains(response.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("unexpected local page response: %d", response.Code)
	}

	crossOrigin := localAPIRequest(http.MethodPost, "/api/servers", map[string]any{"name": "fixture"})
	crossOrigin.Header.Set("Origin", "https://untrusted.invalid")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, crossOrigin)
	if response.Code != http.StatusForbidden {
		t.Fatalf("cross-origin mutation accepted: %d", response.Code)
	}
	wrongHost := localAPIRequest(http.MethodGet, "/", nil)
	wrongHost.Host = "127.0.0.1.attacker.invalid:8318"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, wrongHost)
	if response.Code != http.StatusForbidden {
		t.Fatalf("unexpected Host accepted: %d", response.Code)
	}
}

func TestChatRenderingAssetsStayLocal(t *testing.T) {
	useEphemeralKey(t)
	root := t.TempDir()
	store := &configStore{path: filepath.Join(root, "config.json")}
	server := serverRecord{ID: strings.Repeat("b", 32), Name: "fixture", Address: "host.example", User: "operator", Port: 22}
	if err := store.change(func(config *localConfig) error {
		config.Servers = []serverRecord{server}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	handler := applicationHandler(filepath.Join(root, "audit.log"), store.path, nil, nil)
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, localAPIRequest(http.MethodGet, "/chat?server="+server.ID, nil))
	policy := page.Header().Get("Content-Security-Policy")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `id="chat-trace-template"`) ||
		!strings.Contains(policy, "script-src 'self'") || !strings.Contains(policy, "img-src 'self' https:") {
		t.Fatalf("unexpected chat page: %d", page.Code)
	}
	for path, contentType := range map[string]string{
		"/assets/markdown-it.min.js": "text/javascript",
		"/assets/highlight.min.js":   "text/javascript",
		"/assets/highlight.css":      "text/css",
		"/chat-ui.js":                "text/javascript",
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, localAPIRequest(http.MethodGet, path, nil))
		if !strings.Contains(page.Body.String(), `"`+path+`"`) || response.Code != http.StatusOK ||
			!strings.HasPrefix(response.Header().Get("Content-Type"), contentType) || response.Body.Len() == 0 {
			t.Errorf("missing local rendering asset %s: %d", path, response.Code)
		}
	}
}

func TestLocalControlEndpoints(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := t.TempDir()
	handler := localApplicationHandlerWithShutdown(filepath.Join(root, "audit.log"), filepath.Join(root, "config.json"), cancel)
	check := func(request *http.Request, status int) *httptest.ResponseRecorder {
		t.Helper()
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != status {
			t.Fatalf("%s %s returned %d, want %d", request.Method, request.URL.Path, response.Code, status)
		}
		return response
	}
	health := check(localAPIRequest(http.MethodGet, "/api/health", nil), http.StatusOK)
	if !strings.Contains(health.Body.String(), `"service":"veilbridge"`) {
		t.Fatal("missing service marker")
	}
	payload := map[string]string{}
	check(localAPIRequest(http.MethodGet, "/api/shutdown", nil), http.StatusMethodNotAllowed)
	check(localAPIRequest(http.MethodDelete, "/api/shutdown", payload), http.StatusMethodNotAllowed)
	check(localAPIRequest(http.MethodPost, "/api/shutdown", nil), http.StatusForbidden)
	crossOrigin := localAPIRequest(http.MethodPost, "/api/shutdown", payload)
	crossOrigin.Header.Set("Origin", "https://untrusted.invalid")
	check(crossOrigin, http.StatusForbidden)
	if ctx.Err() != nil {
		t.Fatal("rejected request shut down the service")
	}
	check(localAPIRequest(http.MethodPost, "/api/shutdown", payload), http.StatusNoContent)
	if ctx.Err() == nil {
		t.Fatal("valid request did not shut down the service")
	}
}

func TestServerPageHidesSandboxSettings(t *testing.T) {
	useEphemeralKey(t)
	root := t.TempDir()
	store := &configStore{path: filepath.Join(root, "config.json")}
	if err := store.change(func(config *localConfig) error {
		config.Servers = []serverRecord{{ID: strings.Repeat("a", 32), Name: "fixture", Address: "host.example", User: "operator", Port: 22,
			diagnostic: &sandboxIdentity{User: "diagnostics"}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	applicationHandler(filepath.Join(root, "audit.log"), store.path, nil, nil).ServeHTTP(response, localAPIRequest(http.MethodGet, "/", nil))
	page := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(page, `data-action="test"`) || !strings.Contains(page, `id="blacklist-form"`) ||
		strings.Contains(page, "data-sandbox=") || strings.Contains(page, `id="sandbox-dialog"`) {
		t.Fatalf("unexpected server settings UI: status %d", response.Code)
	}
}

func TestPreviewHidesLogTextAndAcceptsMultibyteQuestions(t *testing.T) {
	useEphemeralKey(t)
	root := t.TempDir()
	store := &configStore{path: filepath.Join(root, "config.json")}
	server := serverRecord{ID: strings.Repeat("a", 32), Name: "fixture", Address: "host.example", User: "operator", Port: 22}
	if err := store.change(func(config *localConfig) error {
		config.Servers = append(config.Servers, server)
		config.Model = modelConfig{Gateway: defaultMagpieGateway, Model: "deepseek-fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	const sensitiveFixture = "SYNTHETIC-PRIVATE-MESSAGE"
	handler := applicationHandler(filepath.Join(root, "audit.log"), store.path,
		func(context.Context, serverRecord) (logSummary, error) {
			summary, err := summarizeJournal([]byte("{\"PRIORITY\":\"3\",\"MESSAGE\":\"" + sensitiveFixture + " timeout\"}\n"))
			return summary, err
		}, func(context.Context, serverRecord) error { return nil })
	request := localAPIRequest(http.MethodPost, "/api/chat/preview", map[string]string{"server_id": server.ID, "question": "How many warnings?"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), sensitiveFixture) || !strings.Contains(response.Body.String(), `"timeout":1`) {
		t.Fatalf("unexpected preview response: %d %s", response.Code, response.Body.String())
	}

	longQuestion := strings.Repeat("界", 4000)
	request = localAPIRequest(http.MethodPost, "/api/chat/preview", map[string]string{"server_id": server.ID, "question": longQuestion})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("valid multibyte question rejected: %d %s", response.Code, response.Body.String())
	}
}

func TestChatConfirmationSendsOnlySyntheticSummaryOnce(t *testing.T) {
	useEphemeralKey(t)
	const sensitiveFixture = "SYNTHETIC-PRIVATE-MESSAGE"
	received := make(chan string, 2)
	magpieServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodGet && request.URL.Path == "/v1/models" {
			_, _ = io.WriteString(writer, `{"data":[{"id":"deepseek-fixture"}]}`)
			return
		}
		if request.URL.Path != "/v1/chat/completions" || request.Header.Get("Authorization") != "Bearer magpie" {
			t.Errorf("unexpected Magpie request: %s %s", request.URL.Path, request.Header.Get("Authorization"))
		}
		contents, _ := io.ReadAll(request.Body)
		received <- string(contents)
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"content":"Synthetic analysis"}}]}`)
	}))
	defer magpieServer.Close()
	root := t.TempDir()
	configPath := filepath.Join(root, "config.json")
	handler := applicationHandler(filepath.Join(root, "audit.log"), configPath,
		func(context.Context, serverRecord) (logSummary, error) {
			return summarizeJournal([]byte(`{"PRIORITY":"3","MESSAGE":"` + sensitiveFixture + ` timeout"}`))
		}, func(_ context.Context, server serverRecord) error {
			if server.credential.auth == nil {
				return sshLoginError("missing in-memory credentials")
			}
			return nil
		})
	send := func(method, path string, body any) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, localAPIRequest(method, path, body))
		return response
	}
	const password = "SYNTHETIC-SSH-PASSWORD"
	response := send(http.MethodPost, "/api/servers", map[string]any{
		"server":   serverRecord{Name: "fixture-host-name", Address: "fixture.example", User: "fixture-user", Port: 22, AuthMethod: "password"},
		"password": password,
	})
	var server serverRecord
	if err := json.Unmarshal(response.Body.Bytes(), &server); response.Code != http.StatusCreated || err != nil || server.ID == "" {
		t.Fatalf("could not create server: %d %s", response.Code, response.Body.String())
	}
	if server.AccessMode != "read_only" {
		t.Fatalf("new server must default to read-only: %q", server.AccessMode)
	}
	if response := send(http.MethodPost, "/api/servers/operation/prepare", serverOperationRequest{ServerID: server.ID, Command: "systemctl restart demo.service"}); response.Code != http.StatusForbidden {
		t.Fatalf("read-only server allowed operation preparation: %d", response.Code)
	}
	configContents, err := os.ReadFile(configPath)
	if err != nil || strings.Contains(string(configContents), password) || strings.Contains(response.Body.String(), password) {
		t.Fatal("SSH password leaked into persistent settings or response")
	}
	if !strings.Contains(string(configContents), `"payload"`) || strings.Contains(string(configContents), "fixture.example") {
		t.Fatal("persistent settings must be encrypted at rest")
	}
	reopened := (&configStore{path: configPath})
	persisted, err := reopened.load()
	if err != nil || len(persisted.Servers) != 1 || persisted.Servers[0].credential.auth == nil {
		t.Fatal("reopening settings must restore the encrypted credential")
	}
	credentialPayload := map[string]string{"password": password}
	response = send(http.MethodPost, "/api/servers/"+server.ID+"/credentials", credentialPayload)
	if response.Code != http.StatusNoContent {
		t.Fatalf("credential update failed: %d", response.Code)
	}
	fingerprintPath := "/api/servers/" + server.ID + "/fingerprint"
	if response := send(http.MethodPost, fingerprintPath, map[string]string{"host_fingerprint": "invalid"}); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid fingerprint update returned %d", response.Code)
	}
	fingerprint := "SHA256:" + strings.Repeat("A", 43)
	if response := send(http.MethodPost, fingerprintPath, map[string]string{"host_fingerprint": fingerprint}); response.Code != http.StatusNoContent {
		t.Fatalf("fingerprint update returned %d", response.Code)
	}
	persisted, err = reopened.load()
	if err != nil || len(persisted.Servers) != 1 || persisted.Servers[0].HostFingerprint != fingerprint {
		t.Fatal("fingerprint did not persist on the existing server")
	}
	if response := send(http.MethodPost, "/api/servers/"+server.ID+"/test", struct{}{}); response.Code != http.StatusOK {
		t.Fatalf("SSH test route failed: %d", response.Code)
	}
	question := map[string]string{"server_id": server.ID, "question": "What is indicated?"}
	if response := send(http.MethodPost, "/api/chat/preview", question); response.Code != http.StatusBadRequest {
		t.Fatalf("preview without saved model accepted: %d", response.Code)
	}
	model := modelConfig{Gateway: magpieServer.URL + "/v1", Model: "unlisted-model"}
	if response := send(http.MethodPost, "/api/model", model); response.Code != http.StatusBadRequest {
		t.Fatalf("unknown model accepted: %d", response.Code)
	}
	model.Model = "deepseek-fixture"
	if response := send(http.MethodPost, "/api/model", model); response.Code != http.StatusOK {
		t.Fatalf("could not save model: %d %s", response.Code, response.Body.String())
	}
	chatPath := "/chat?server=" + server.ID
	if response := send(http.MethodGet, chatPath, nil); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `id="send-chat"`) || strings.Contains(response.Body.String(), `id="model-form"`) || strings.Contains(response.Body.String(), `id="chat-scope"`) || strings.Contains(response.Body.String(), `id="prepare-operation"`) {
		t.Fatalf("chat page failed: %d", response.Code)
	}
	if response := send(http.MethodPost, "/api/servers/"+server.ID+"/permission", map[string]string{"access_mode": "operations"}); response.Code != http.StatusNoContent {
		t.Fatalf("could not enable operations: %d", response.Code)
	}
	response = send(http.MethodGet, chatPath, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("operations chat page failed: %d", response.Code)
	}
	for _, expected := range []string{`id="prepare-operation"`, `id="exec-command"`, `id="exec-output"`, `id="operation-confirmation"`, `id="extract-commands"`, `执行操作`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("operations chat page missing %s", expected)
		}
	}
	for _, sharedChatID := range []string{`id="question-form"`, `id="answers"`, `id="chat-status"`} {
		if strings.Count(response.Body.String(), sharedChatID) != 1 {
			t.Errorf("operations chat must render one element matching %s", sharedChatID)
		}
	}
	if response := send(http.MethodGet, "/", nil); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `id="model-form"`) || !strings.Contains(response.Body.String(), model.Model) {
		t.Fatalf("model settings missing from server list: %d", response.Code)
	}
	response = send(http.MethodPost, "/api/chat/preview", question)
	if response.Code != http.StatusOK {
		t.Fatalf("preview failed: %d %s", response.Code, response.Body.String())
	}
	var preview struct {
		ID string `json:"preview_id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &preview); err != nil || preview.ID == "" {
		t.Fatalf("missing preview id: %v", err)
	}

	if len(received) != 0 {
		t.Fatal("preview sent a model request before confirmation")
	}
	confirmation := map[string]string{"preview_id": preview.ID}
	response = send(http.MethodPost, "/api/chat/analyze", confirmation)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Synthetic analysis") || len(received) != 1 {
		t.Fatalf("invalid analysis response: %d %s", response.Code, response.Body.String())
	}
	prompt := <-received
	for _, disallowed := range []string{sensitiveFixture, server.Name, server.Address, server.User, password, `"tools"`} {
		if strings.Contains(prompt, disallowed) {
			t.Errorf("model request included %q", disallowed)
		}
	}
	if !strings.Contains(prompt, question["question"]) || !strings.Contains(prompt, `\"timeout\":1`) {
		t.Fatal("model request missing the confirmed question or statistics")
	}
	if response := send(http.MethodPost, "/api/chat/analyze", confirmation); response.Code != http.StatusGone {
		t.Fatalf("preview was reusable: %d", response.Code)
	}
	if response := send(http.MethodDelete, "/api/servers/"+server.ID, struct{}{}); response.Code != http.StatusNoContent {
		t.Fatalf("could not remove server: %d", response.Code)
	}
	store := &configStore{path: configPath}
	settings, err := store.load()
	if err != nil || settings.Model != model || len(settings.Servers) != 0 {
		t.Fatalf("incorrect persisted settings: %+v (%v)", settings, err)
	}
}

func TestMagpieGatewayStaysOnLoopback(t *testing.T) {
	for _, invalid := range []string{"http://192.0.2.1:3425/v1", "http://localhost.example:3425/v1", "http://127.0.0.1/v1", "http://operator@127.0.0.1:3425/v1", "http://127.0.0.1:3425/v2"} {
		if _, err := validateMagpieGateway(invalid); err == nil {
			t.Errorf("unexpected gateway accepted: %s", invalid)
		}
	}
	if normalized, err := validateMagpieGateway("http://localhost:3425"); err != nil || normalized != defaultMagpieGateway {
		t.Fatalf("gateway not normalized: %q (%v)", normalized, err)
	}
	redirected := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected <- struct{}{} }))
	defer upstream.Close()
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, upstream.URL, http.StatusTemporaryRedirect)
	}))
	defer gateway.Close()
	if _, err := fetchMagpieModels(context.Background(), gateway.URL); err == nil {
		t.Fatal("redirecting gateway was accepted")
	}
	if len(redirected) != 0 {
		t.Fatal("gateway redirect was followed")
	}
}
