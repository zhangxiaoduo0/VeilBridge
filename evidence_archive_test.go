package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openstudy/internal/hosthelper"
)

func TestLiveChatArchivesEvidenceWithoutSendingItToMagpie(t *testing.T) {
	useEphemeralKey(t)
	const raw = "fixture-private-unfiltered-log"
	const script = "grep Failed ssh_auth.tsv | awk '{print $NF}' | sort | uniq -c"
	server := testHelperServer(t, "read_only")
	host := helperTestSSH(t, &server, hosthelper.Request{Kind: "auth_query", Script: script, IncludeEvidence: true}, "ok", json.RawMessage(`{"exit_code":0,"output":"2 192.0.2.10"}`), []byte(raw))
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var body struct {
			Messages []agentMessage `json:"messages"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		if len(body.Messages) == 2 {
			args, _ := json.Marshal(map[string]string{"script": script})
			fmt.Fprintf(writer, `data: {"id":"query","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"query","type":"function","function":{"name":%q,"arguments":%q}}]},"finish_reason":"tool_calls"}]}`+"\n\ndata: [DONE]\n\n", authQueryToolName, string(args))
			return
		}
		if len(body.Messages) != 4 || !strings.Contains(body.Messages[3].Content, "2 192.0.2.10") || strings.Contains(body.Messages[3].Content, raw) || strings.Contains(body.Messages[3].Content, `"evidence"`) {
			t.Errorf("unexpected tool result passed to model: %+v", body.Messages)
		}
		fmt.Fprint(writer, `data: {"id":"answer","choices":[{"index":0,"delta":{"content":"采样内失败两次"},"finish_reason":"stop"}]}`+"\n\ndata: [DONE]\n\n")
	}))
	defer gateway.Close()
	config := &configStore{path: filepath.Join(t.TempDir(), "config.json")}
	if err := config.change(func(settings *localConfig) error {
		settings.Servers = []serverRecord{server}
		settings.Model = modelConfig{Gateway: gateway.URL, Model: "fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	store := &conversationStore{config: config}
	session := conversation{ID: strings.Repeat("d", 32), ServerID: server.ID}
	if err := store.write(session); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	liveChatWithStore(store, nil).ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/live", map[string]any{
		"server_id": server.ID, "session_id": session.ID, "revision": session.Revision, "question": "查认证日志", "scope": "auto", "agent": true, "save_evidence": true,
	}))
	if err := <-host; err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"type":"done"`) || !strings.Contains(response.Body.String(), "已加密保存") || strings.Contains(response.Body.String(), raw) {
		t.Fatalf("unexpected stream: %d %s", response.Code, response.Body.String())
	}
	directory := filepath.Join(filepath.Dir(config.path), "evidence", server.ID, session.ID)
	files, err := os.ReadDir(directory)
	if err != nil || len(files) != 1 {
		t.Fatalf("expected one encrypted archive: %v %v", files, err)
	}
	file := filepath.Join(directory, files[0].Name())
	contents, err := os.ReadFile(file)
	var envelope sealedConfig
	if err != nil || strings.Contains(string(contents), raw) || json.Unmarshal(contents, &envelope) != nil {
		t.Fatalf("archive not encrypted: %v", err)
	}
	plain, err := envelope.decrypt(config.sealer)
	var archived struct {
		Report hosthelper.Report `json:"report"`
	}
	if err != nil || json.Unmarshal(plain, &archived) != nil || string(archived.Report.Evidence) != raw {
		t.Fatalf("could not recover archived evidence: %v", err)
	}
	response = httptest.NewRecorder()
	evidenceHandler(store).ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/evidence/delete", map[string]string{"server_id": server.ID, "session_id": session.ID}))
	if response.Code != http.StatusNoContent {
		t.Fatalf("delete failed: %d %s", response.Code, response.Body.String())
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("archive was not removed: %v", err)
	}
	recovered, err := store.snapshot(server.ID, session.ID, 1)
	if err != nil || len(recovered.Messages) != 2 || recovered.Messages[1].Content != "采样内失败两次" {
		t.Fatalf("removing evidence affected the conversation: %v %+v", err, recovered)
	}
}
