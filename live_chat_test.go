package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestLiveChatStreamsFreshProcessSnapshotWithHistory(t *testing.T) {
	useEphemeralKey(t)
	const processSnapshot = "PID PPID %CPU %MEM STAT COMMAND\n421   1  1.2  0.4 Ss demo-worker"
	const previousQuestion = "现在有哪些进程？"
	const followUp = "哪个排在第一？"
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var payload struct {
			Model    string        `json:"model"`
			Stream   bool          `json:"stream"`
			Messages []chatMessage `json:"messages"`
			Tools    any           `json:"tools"`
		}
		err := json.NewDecoder(request.Body).Decode(&payload)
		if err != nil || request.URL.Path != "/v1/chat/completions" || request.Header.Get("Authorization") != "Bearer magpie" ||
			!payload.Stream || payload.Model != "deepseek-fixture" || payload.Tools != nil || len(payload.Messages) != 4 {
			t.Error("invalid gateway request")
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		if payload.Messages[1].Content != previousQuestion || !strings.Contains(payload.Messages[3].Content, followUp) ||
			!strings.Contains(payload.Messages[3].Content, processSnapshot) || strings.Contains(payload.Messages[3].Content, "private.example") {
			t.Error("gateway payload did not contain the expected history and scoped snapshot")
		}
		writer.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		_, _ = fmt.Fprint(writer, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"do not emit this\"}}]}\n\n"+
			"data: {\"choices\":[{\"delta\":{\"content\":\"<think>private draft</think>\"}}]}\n\n"+
			"data: {\"choices\":[{\"delta\":{\"content\":\"进程 \"}}]}\n\n"+
			"data: {\"choices\":[{\"delta\":{\"content\":\"421\"}}]}\n\n"+
			"data: [DONE]\n\n")
	}))
	defer gateway.Close()
	store := &configStore{path: filepath.Join(t.TempDir(), "settings.json")}
	server := serverRecord{ID: strings.Repeat("a", 32), Address: "private.example"}
	if err := store.change(func(config *localConfig) error {
		config.Servers = []serverRecord{server}
		config.Model = modelConfig{Gateway: gateway.URL, Model: "deepseek-fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var scopes []string
	handler := liveChatHandler(store, func(_ context.Context, selected serverRecord, scope string) (string, error) {
		if selected.ID != server.ID {
			t.Fatal("unexpected server selected")
		}
		scopes = append(scopes, scope)
		return processSnapshot, nil
	})
	response := httptest.NewRecorder()
	input := map[string]any{"server_id": server.ID, "question": followUp, "scope": "auto", "history": []chatMessage{
		{Role: "user", Content: previousQuestion}, {Role: "assistant", Content: "已采集进程快照。"},
	}}
	handler.ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/live", input))
	if response.Code != http.StatusOK || !response.Flushed || len(scopes) != 1 || scopes[0] != "processes" {
		t.Fatalf("unexpected live chat status %d or scopes %v", response.Code, scopes)
	}
	stream := response.Body.String()
	if !strings.Contains(stream, `"text":"进程 ","type":"delta"`) || !strings.Contains(stream, `"text":"421","type":"delta"`) ||
		!strings.Contains(stream, `"type":"done"`) || strings.Contains(stream, processSnapshot) {
		t.Fatalf("unexpected stream: %s", stream)
	}
	if !strings.Contains(stream, `"text":"do not emit this","type":"thinking"`) ||
		!strings.Contains(stream, `"text":"private draft","type":"thinking"`) ||
		strings.Contains(stream, `private draft</think>`) {
		t.Fatal("thinking events did not stay separate from reply")
	}
	input["scope"] = "unrecognized"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/live", input))
	if response.Code != http.StatusBadRequest || len(scopes) != 1 {
		t.Fatal("invalid scope reached the SSH collector")
	}
}

func TestCommandExtractSelectsOnlySavedFinalReplySource(t *testing.T) {
	useEphemeralKey(t)
	const script = "CID=$(printf '%s' '中文')\nprintf '%s\\n' \\\n  \"$CID\" | cat\ncat <<'EOF'\n值：中文\nEOF\n"
	requests := 0
	selection := `{"groups":[{"label":"待执行命令","ids":[1]}]}`
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		var payload struct {
			Stream   bool          `json:"stream"`
			Messages []chatMessage `json:"messages"`
		}
		err := json.NewDecoder(request.Body).Decode(&payload)
		if err != nil || !payload.Stream || len(payload.Messages) != 2 || strings.Contains(payload.Messages[1].Content, "previous-only") ||
			((requests == 2 || requests == 3) && (!strings.Contains(payload.Messages[1].Content, "方案 B") || !strings.Contains(payload.Messages[1].Content, "df -h"))) {
			t.Error("invalid command extraction request")
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		writer.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		chatFixtureChunk(writer, "extract", selection, "stop", nil, true)
	}))
	defer gateway.Close()
	configStore := &configStore{path: filepath.Join(t.TempDir(), "settings.json")}
	server := serverRecord{ID: strings.Repeat("b", 32), Address: "fixture.example", AccessMode: "operations"}
	readonly := serverRecord{ID: strings.Repeat("a", 32), Address: "readonly.example", AccessMode: "read_only"}
	if err := configStore.change(func(config *localConfig) error {
		config.Servers = []serverRecord{server, readonly}
		config.Model = modelConfig{Gateway: gateway.URL, Model: "deepseek-fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	store := &conversationStore{config: configStore}
	session := conversation{ID: strings.Repeat("c", 32), ServerID: server.ID}
	if err := store.write(session); err != nil {
		t.Fatal(err)
	}
	post := func(serverID string, revision, replyID int, extra ...string) *httptest.ResponseRecorder {
		input := map[string]any{"server_id": serverID, "session_id": session.ID, "revision": revision, "reply_id": replyID}
		if len(extra) > 0 {
			input["reply"] = extra[0]
		}
		response := httptest.NewRecorder()
		applicationHandler("", configStore.path, nil, nil).ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/commands", input))
		return response
	}
	var result struct {
		Groups []struct {
			Label  string `json:"label"`
			Script string `json:"script"`
		} `json:"groups"`
	}
	readResult := func(response *httptest.ResponseRecorder) {
		t.Helper()
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &result) != nil {
			t.Fatalf("invalid extraction response: %d %s", response.Code, response.Body.String())
		}
	}
	if err := store.saveTurn(&session, "previous-only", "```bash veilbridge-execute\n"+script+"```"); err != nil {
		t.Fatal(err)
	}
	readResult(post(server.ID, session.Revision, 1))
	if requests != 1 || len(result.Groups) != 1 || result.Groups[0].Script != script {
		t.Fatalf("marked script changed or reached model: requests=%d %+v", requests, result.Groups)
	}
	if err := store.saveTurn(&session, "请比较两个方案", "方案 A `df -h`\n\n方案 B\n\n```bash\n"+script+"```\n\n最后运行 `uptime`。"); err != nil {
		t.Fatal(err)
	}
	selection = `{"groups":[{"label":"方案 A","ids":[1]},{"label":"方案 B","ids":[2,3]}]}`
	for _, invalid := range []struct {
		response *httptest.ResponseRecorder
		status   int
	}{
		{post(server.ID, session.Revision, 1), http.StatusConflict},
		{post(server.ID, 1, 1), http.StatusConflict},
		{post(server.ID, session.Revision, 2, "untrusted copy"), http.StatusBadRequest},
		{post(readonly.ID, session.Revision, 2), http.StatusForbidden},
	} {
		if invalid.response.Code != invalid.status || requests != 1 {
			t.Fatalf("invalid extraction reached model: %d %s", invalid.response.Code, invalid.response.Body.String())
		}
	}
	readResult(post(server.ID, session.Revision, 2))
	if requests != 2 || len(result.Groups) != 2 || result.Groups[0].Script != "df -h" || result.Groups[1].Script != script+"uptime" {
		t.Fatalf("alternative sources were modified or combined: requests=%d %+v", requests, result.Groups)
	}
	selection = `{"groups":[{"label":"invented","ids":[999]}]}`
	if response := post(server.ID, session.Revision, 2); response.Code != http.StatusBadGateway || requests != 3 {
		t.Fatalf("unknown source accepted: %d %s", response.Code, response.Body.String())
	}
	if err := store.saveTurn(&session, "只给结论", "所有检查已完成。"); err != nil {
		t.Fatal(err)
	}
	selection = `{"groups":[]}`
	readResult(post(server.ID, session.Revision, 3))
	if requests != 4 || len(result.Groups) != 0 {
		t.Fatalf("plain answer produced commands: requests=%d %+v", requests, result.Groups)
	}
}
