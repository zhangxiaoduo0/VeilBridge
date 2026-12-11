package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConversationSessionsRecoverAndIsolate(t *testing.T) {
	useEphemeralKey(t)
	config := &configStore{path: filepath.Join(t.TempDir(), "config.json")}
	server := serverRecord{ID: strings.Repeat("1", 32), Name: "one", Address: "one.example"}
	other := serverRecord{ID: strings.Repeat("2", 32), Name: "two", Address: "two.example"}
	if err := config.change(func(settings *localConfig) error {
		settings.Servers = []serverRecord{server, other}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	store := &conversationStore{config: config}
	handler := conversationsHandler(store)
	create := func() conversation {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/conversations", map[string]any{"server_id": server.ID, "action": "create"}))
		var session conversation
		if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &session) != nil {
			t.Fatalf("create: %d %s", response.Code, response.Body.String())
		}
		return session
	}
	first, second := create(), create()
	if first.ID == second.ID {
		t.Fatal("session IDs are identical")
	}
	if err := store.saveTurn(&first, "秘密问题", "秘密答案"); err != nil {
		t.Fatal(err)
	}
	if err := store.saveTurn(&second, "第二个会话", "第二个答案"); err != nil {
		t.Fatal(err)
	}
	ciphertext, err := os.ReadFile(store.path(server.ID, first.ID))
	if err != nil || strings.Contains(string(ciphertext), "秘密") {
		t.Fatalf("plaintext found or file missing: %v", err)
	}
	recoveredStore := &conversationStore{config: &configStore{path: config.path}}
	recovered, err := recoveredStore.snapshot(server.ID, first.ID, first.Revision)
	if err != nil || len(recovered.Messages) != 2 || recovered.Messages[0].Content != "秘密问题" || recovered.Messages[1].Content != "秘密答案" {
		t.Fatalf("recovery failed: %+v %v", recovered, err)
	}
	if _, err := recoveredStore.snapshot(other.ID, first.ID, first.Revision); !os.IsNotExist(err) {
		t.Fatalf("cross-server access: %v", err)
	}
	stale := recovered
	stale.Revision--
	if err := recoveredStore.saveTurn(&stale, "冲突", "不能保存"); err != errConversationConflict {
		t.Fatalf("stale update: %v", err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, localAPIRequest(http.MethodGet, "/api/chat/conversations?server_id="+server.ID, nil))
	var list []conversation
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &list) != nil || len(list) != 2 {
		t.Fatalf("list sessions: %d %s", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, localAPIRequest(http.MethodGet, "/api/chat/conversations?server_id="+other.ID+"&id="+first.ID, nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("cross-server API access: %d", response.Code)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/conversations", map[string]any{"server_id": server.ID, "id": second.ID, "revision": second.Revision, "action": "delete"}))
	if response.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", response.Code, response.Body.String())
	}
	if _, err := store.snapshot(server.ID, second.ID, second.Revision); !os.IsNotExist(err) {
		t.Fatalf("deleted session remains: %v", err)
	}
}

func TestAgentInvalidToolCallRecoverySavesConversation(t *testing.T) {
	useEphemeralKey(t)
	requests := 0
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		var body struct {
			Messages []agentMessage `json:"messages"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		switch requests {
		case 1:
			fmt.Fprint(writer, `data: {"id":"r1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"invalid","type":"function","function":{"name":"query_host_diagnostics","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`+"\n\ndata: [DONE]\n\n")
		case 2:
			if len(body.Messages) != 4 || body.Messages[3].ToolCallID != "invalid" || !strings.Contains(body.Messages[3].Content, "未执行") {
				t.Errorf("missing rejected call result: %+v", body.Messages)
			}
			fmt.Fprint(writer, `data: {"id":"r2","choices":[{"index":0,"delta":{"content":"已根据可用证据回答。"},"finish_reason":"stop"}]}`+"\n\ndata: [DONE]\n\n")
		default:
			t.Error("unexpected model request")
		}
	}))
	defer gateway.Close()
	config := &configStore{path: filepath.Join(t.TempDir(), "config.json")}
	server := serverRecord{ID: strings.Repeat("6", 32), Address: "fixture.example"}
	if err := config.change(func(settings *localConfig) error {
		settings.Servers = []serverRecord{server}
		settings.Model = modelConfig{Gateway: gateway.URL, Model: "fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	store := &conversationStore{config: config}
	session := conversation{ID: strings.Repeat("d", 32), ServerID: server.ID, Title: "新会话", Messages: []chatMessage{}}
	if err := store.write(session); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	liveChatWithStore(store, func(context.Context, serverRecord, string) (string, error) {
		t.Fatal("invalid tool call reached the collector")
		return "", nil
	}).ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/live", map[string]any{
		"server_id": server.ID, "session_id": session.ID, "revision": 0, "question": "分析", "scope": "auto", "agent": true,
	}))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"type":"done"`) || strings.Contains(response.Body.String(), `"type":"error"`) {
		t.Fatalf("recovered response failed: %d %s", response.Code, response.Body.String())
	}
	stored, err := store.snapshot(server.ID, session.ID, 1)
	if err != nil || len(stored.Messages) != 2 || stored.Messages[0].Content != "分析" || stored.Messages[1].Content != "已根据可用证据回答。" {
		t.Fatalf("recovered answer was not saved: %+v %v", stored, err)
	}
}

func TestConversationSummaryResumesThroughGateway(t *testing.T) {
	useEphemeralKey(t)
	requests := 0
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		var body struct {
			Messages []chatMessage `json:"messages"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		if requests == 1 {
			if len(body.Messages) != 2 || !strings.Contains(body.Messages[1].Content, "方案 B") || strings.Contains(body.Messages[1].Content, "recent3") {
				t.Errorf("incorrect summary input: %+v", body.Messages)
			}
			fmt.Fprint(writer, "data: {\"choices\":[{\"delta\":{\"content\":\"用户选择了方案 B\"}}]}\n\ndata: [DONE]\n\n")
			return
		}
		if len(body.Messages) != 7 || !strings.Contains(body.Messages[1].Content, "方案 B") || body.Messages[2].Content != "recent3" || !strings.Contains(body.Messages[6].Content, "继续") {
			t.Errorf("summary or recent context missing: %+v", body.Messages)
		}
		fmt.Fprint(writer, "data: {\"choices\":[{\"delta\":{\"content\":\"继续方案 B\"}}]}\n\ndata: [DONE]\n\n")
	}))
	defer gateway.Close()
	config := &configStore{path: filepath.Join(t.TempDir(), "config.json")}
	server := serverRecord{ID: strings.Repeat("3", 32), Address: "fixture.example"}
	if err := config.change(func(settings *localConfig) error {
		settings.Servers = []serverRecord{server}
		settings.Model = modelConfig{Gateway: gateway.URL, Model: "fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	store := &conversationStore{config: config}
	session := conversation{ID: strings.Repeat("a", 32), ServerID: server.ID, Title: "fixture", Messages: []chatMessage{
		{Role: "user", Content: "方案 B"}, {Role: "assistant", Content: "选择 nginx 官方源"},
		{Role: "user", Content: "recent1"}, {Role: "assistant", Content: "reply1"},
		{Role: "user", Content: "recent2"}, {Role: "assistant", Content: "reply2"},
		{Role: "user", Content: "recent3"}, {Role: "assistant", Content: "reply3"},
		{Role: "user", Content: "recent4"}, {Role: "assistant", Content: "reply4"},
	}}
	if err := store.write(session); err != nil {
		t.Fatal(err)
	}
	handler := liveChatWithStore(store, func(context.Context, serverRecord, string) (string, error) { return "fixture", nil })
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/live", map[string]any{"server_id": server.ID, "session_id": session.ID, "revision": 0, "question": "继续", "scope": "auto"}))
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"type":"done"`) || requests != 2 {
		t.Fatalf("live chat: %d %s", response.Code, response.Body.String())
	}
	restored, err := store.snapshot(server.ID, session.ID, 1)
	if err != nil || restored.Summarized != 6 || len(restored.Messages) != 12 || restored.Messages[11].Content != "继续方案 B" {
		t.Fatalf("saved conversation: %+v %v", restored, err)
	}
}

func TestConversationSummaryFailurePreservesHistory(t *testing.T) {
	useEphemeralKey(t)
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) { http.Error(writer, "failed", 500) }))
	defer gateway.Close()
	config := &configStore{path: filepath.Join(t.TempDir(), "config.json")}
	server := serverRecord{ID: strings.Repeat("4", 32), Address: "fixture.example"}
	if err := config.change(func(settings *localConfig) error {
		settings.Servers = []serverRecord{server}
		settings.Model = modelConfig{Gateway: gateway.URL, Model: "fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	store := &conversationStore{config: config}
	session := conversation{ID: strings.Repeat("b", 32), ServerID: server.ID}
	for index := 0; index < 5; index++ {
		session.Messages = append(session.Messages, chatMessage{Role: "user", Content: "question"}, chatMessage{Role: "assistant", Content: "answer"})
	}
	if err := store.write(session); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	liveChatWithStore(store, func(context.Context, serverRecord, string) (string, error) {
		t.Fatal("unexpected collection")
		return "", nil
	}).ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/live", map[string]any{"server_id": server.ID, "session_id": session.ID, "revision": 0, "question": "继续", "scope": "auto"}))
	if !strings.Contains(response.Body.String(), "会话摘要失败") || strings.Contains(response.Body.String(), `"type":"done"`) {
		t.Fatalf("missing error: %s", response.Body.String())
	}
	stored, err := store.snapshot(server.ID, session.ID, 0)
	if err != nil || stored.Summarized != 0 || len(stored.Messages) != 10 {
		t.Fatalf("history changed: %+v %v", stored, err)
	}
}

func TestConversationCompressionHandlesOversizedRecentTurn(t *testing.T) {
	session := conversation{Messages: []chatMessage{{Role: "user", Content: "old"}, {Role: "assistant", Content: "old reply"}, {Role: "user", Content: "new"}, {Role: "assistant", Content: strings.Repeat("x", 50<<10)}}}
	if end := session.compressionEnd(); end != len(session.Messages) {
		t.Fatalf("oversized turn not selected for summary: %d", end)
	}
}

func TestConversationModelWaitDoesNotBlockOtherSessions(t *testing.T) {
	useEphemeralKey(t)
	started, release := make(chan struct{}), make(chan struct{})
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		close(started)
		<-release
		http.Error(writer, "failed", 500)
	}))
	defer gateway.Close()
	config := &configStore{path: filepath.Join(t.TempDir(), "config.json")}
	server := serverRecord{ID: strings.Repeat("5", 32), Address: "fixture.example"}
	if err := config.change(func(settings *localConfig) error {
		settings.Servers = []serverRecord{server}
		settings.Model = modelConfig{Gateway: gateway.URL, Model: "fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	store := &conversationStore{config: config}
	session := conversation{ID: strings.Repeat("c", 32), ServerID: server.ID}
	for index := 0; index < 5; index++ {
		session.Messages = append(session.Messages, chatMessage{Role: "user", Content: "question"}, chatMessage{Role: "assistant", Content: "answer"})
	}
	if err := store.write(session); err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		liveChatWithStore(store, func(context.Context, serverRecord, string) (string, error) { return "", nil }).ServeHTTP(httptest.NewRecorder(), localAPIRequest(http.MethodPost, "/api/chat/live", map[string]any{"server_id": server.ID, "session_id": session.ID, "revision": 0, "question": "继续", "scope": "auto"}))
	}()
	<-started
	listed := make(chan int, 1)
	go func() {
		response := httptest.NewRecorder()
		conversationsHandler(store).ServeHTTP(response, localAPIRequest(http.MethodGet, "/api/chat/conversations?server_id="+server.ID, nil))
		listed <- response.Code
	}()
	select {
	case code := <-listed:
		if code != http.StatusOK {
			t.Errorf("list failed: %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Error("listing blocked by summary request")
	}
	close(release)
	<-finished
}
