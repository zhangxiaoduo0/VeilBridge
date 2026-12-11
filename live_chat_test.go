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

func TestCommandExtractRunsOnDemandAndFiltersOutput(t *testing.T) {
	useEphemeralKey(t)
	requests := 0
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		var payload struct {
			Stream   bool          `json:"stream"`
			Messages []chatMessage `json:"messages"`
		}
		err := json.NewDecoder(request.Body).Decode(&payload)
		if err != nil || !payload.Stream || len(payload.Messages) != 2 ||
			!strings.Contains(payload.Messages[1].Content, "systemctl status nginx") {
			t.Error("invalid command extraction request")
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		writer.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		_, _ = fmt.Fprint(writer, "data: {\"choices\":[{\"delta\":{\"content\":\"$ systemctl status nginx\\n# 说明\\n中文解释\\n\\nsystemctl status nginx\\nuptime\"}}]}\n\ndata: [DONE]\n\n")
	}))
	defer gateway.Close()
	store := &configStore{path: filepath.Join(t.TempDir(), "settings.json")}
	server := serverRecord{ID: strings.Repeat("b", 32), Address: "private.example"}
	if err := store.change(func(config *localConfig) error {
		config.Servers = []serverRecord{server}
		config.Model = modelConfig{Gateway: gateway.URL, Model: "deepseek-fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	handler := commandExtractHandler(store)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/commands", map[string]string{
		"server_id": server.ID,
		"reply":     "请执行 systemctl status nginx 查看状态。",
	}))
	if response.Code != http.StatusOK || requests != 1 {
		t.Fatalf("unexpected status %d or request count %d", response.Code, requests)
	}
	var result struct {
		Commands []string `json:"commands"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if len(result.Commands) != 2 || result.Commands[0] != "systemctl status nginx" || result.Commands[1] != "uptime" {
		t.Fatalf("unexpected extracted commands: %v", result.Commands)
	}

	response = httptest.NewRecorder()
	handler.ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/commands", map[string]string{
		"server_id": server.ID, "reply": "   ",
	}))
	if response.Code != http.StatusBadRequest || requests != 1 {
		t.Fatal("empty reply reached the gateway")
	}
}
