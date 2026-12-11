package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentMultipleRoundsAndScopeIsolation(t *testing.T) {
	requests := 0
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		if request.URL.Path != "/v1/chat/completions" || request.Header.Get("Authorization") != "Bearer magpie" {
			t.Error("request bypassed configured gateway")
		}
		var body struct {
			Messages []agentMessage `json:"messages"`
			Tools    []any          `json:"tools"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		switch requests {
		case 1:
			fmt.Fprint(writer, "data: {\"id\":\"r1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call1\",\"type\":\"function\",\"function\":{\"name\":\"read_host_diagnostics\",\"arguments\":\"{\\\"scope\\\":\\\"resources\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n")
		case 2:
			if len(body.Messages) != 4 || body.Messages[3].Role != "tool" || !strings.Contains(body.Messages[3].Content, "synthetic-resource") {
				t.Error("missing first tool result")
			}
			fmt.Fprint(writer, "data: {\"id\":\"r2\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call2\",\"type\":\"function\",\"function\":{\"name\":\"read_host_diagnostics\",\"arguments\":\"{\\\"scope\\\":\\\"processes\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n")
		case 3:
			if len(body.Messages) != 6 || !strings.Contains(body.Messages[5].Content, "synthetic-process") {
				t.Error("missing second tool result")
			}
			fmt.Fprint(writer, "data: {\"id\":\"r3\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"分析完成\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
		default:
			t.Error("unexpected request")
		}
	}))
	defer gateway.Close()
	var scopes []string
	var output strings.Builder
	server := serverRecord{ID: "selected"}
	err := runDiagnosticAgent(context.Background(), gateway.URL+"/v1", "fixture", "为什么卡", nil, server, func(_ context.Context, selected serverRecord, scope string) (string, error) {
		if selected.ID != server.ID {
			t.Fatal("wrong target server")
		}
		scopes = append(scopes, scope)
		if scope == "resources" {
			return "synthetic-resource", nil
		}
		return "synthetic-process", nil
	}, func(kind, text string) error {
		if kind == "delta" {
			output.WriteString(text)
		}
		return nil
	})
	if err != nil || requests != 3 || strings.Join(scopes, ",") != "resources,processes" || output.String() != "分析完成" {
		t.Fatalf("unexpected agent result: %v, requests=%d, scopes=%v, output=%s", err, requests, scopes, output.String())
	}
}

func TestAgentRunsBeyondTwoHundredCollectionRounds(t *testing.T) {
	const collectionRounds = 201
	requests := 0
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		writer.Header().Set("Content-Type", "text/event-stream")
		if requests <= collectionRounds {
			fmt.Fprintf(writer, "data: {\"id\":\"r%d\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call%d\",\"type\":\"function\",\"function\":{\"name\":\"read_host_diagnostics\",\"arguments\":\"{\\\"scope\\\":\\\"resources\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n", requests, requests)
			return
		}
		fmt.Fprint(writer, "data: {\"id\":\"final\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"已完成 201 轮采集\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer gateway.Close()
	calls := 0
	completedQueries := 0
	err := runDiagnosticAgent(context.Background(), gateway.URL+"/v1", "fixture", "test", nil, serverRecord{}, func(context.Context, serverRecord, string) (string, error) {
		calls++
		return "fixture", nil
	}, func(kind, _ string) error {
		if kind == "tool_done" {
			completedQueries++
		}
		return nil
	})
	if err != nil || requests != collectionRounds+1 || calls != collectionRounds || completedQueries != collectionRounds {
		t.Fatalf("agent stopped before final answer: requests=%d calls=%d completed=%d error=%v", requests, calls, completedQueries, err)
	}
}

func TestAgentAcceptsFourParallelToolRequests(t *testing.T) {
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
		if requests == 1 {
			fmt.Fprint(writer, `data: {"id":"r1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"one","type":"function","function":{"name":"read_host_diagnostics","arguments":"{\"scope\":\"resources\"}"}},{"index":1,"id":"two","type":"function","function":{"name":"read_host_diagnostics","arguments":"{\"scope\":\"warnings\"}"}},{"index":2,"id":"three","type":"function","function":{"name":"read_host_diagnostics","arguments":"{\"scope\":\"processes\"}"}},{"index":3,"id":"four","type":"function","function":{"name":"read_host_diagnostics","arguments":"{\"scope\":\"resources\"}"}}]},"finish_reason":"tool_calls"}]}`+"\n\ndata: [DONE]\n\n")
			return
		}
		if len(body.Messages) != 7 || len(body.Messages[2].ToolCalls) != 4 || body.Messages[6].ToolCallID != "four" {
			t.Errorf("not all tool results returned: %+v", body.Messages)
		}
		fmt.Fprint(writer, "data: {\"id\":\"r2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"完成\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer gateway.Close()
	calls := 0
	err := runDiagnosticAgent(context.Background(), gateway.URL+"/v1", "fixture", "test", nil, serverRecord{}, func(context.Context, serverRecord, string) (string, error) {
		calls++
		return "fixture", nil
	}, func(string, string) error { return nil })
	if err != nil || requests != 2 || calls != 4 {
		t.Fatalf("four valid tool requests: %v requests=%d calls=%d", err, requests, calls)
	}
}

func TestAgentRetriesTruncatedToolCallWithoutExecutingIt(t *testing.T) {
	requests := 0
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		writer.Header().Set("Content-Type", "text/event-stream")
		if requests == 1 {
			fmt.Fprint(writer, `data: {"id":"r1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"partial","type":"function","function":{"name":"read_host_diagnostics","arguments":"{\"scope\":"}}]},"finish_reason":"length"}]}`+"\n\ndata: [DONE]\n\n")
			return
		}
		fmt.Fprint(writer, "data: {\"id\":\"r2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"采集未完成\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer gateway.Close()
	calls := 0
	err := runDiagnosticAgent(context.Background(), gateway.URL+"/v1", "fixture", "test", nil, serverRecord{}, func(context.Context, serverRecord, string) (string, error) {
		calls++
		return "", nil
	}, func(string, string) error { return nil })
	if err != nil || requests != 2 || calls != 0 {
		t.Fatalf("truncated tool call: %v requests=%d calls=%d", err, requests, calls)
	}
}

func TestAgentPreservesLongPreviousAnswer(t *testing.T) {
	useEphemeralKey(t)
	previous := strings.Repeat("先前说明", 600) + "\n方案 B：使用 nginx 官方源。"
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var body struct {
			Messages []agentMessage `json:"messages"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil || len(body.Messages) != 4 || body.Messages[2].Content != previous || body.Messages[3].Content != "方案b" {
			t.Error("long answer or follow-up was truncated before reaching the model")
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(writer, "data: {\"id\":\"context\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"你选择了方案 B。\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer gateway.Close()
	store := &configStore{path: filepath.Join(t.TempDir(), "settings.json")}
	server := serverRecord{ID: strings.Repeat("c", 32), Address: "fixture.example", AccessMode: "operations"}
	if err := store.change(func(config *localConfig) error {
		config.Servers = []serverRecord{server}
		config.Model = modelConfig{Gateway: gateway.URL, Model: "fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	handler := liveChatHandler(store, func(context.Context, serverRecord, string) (string, error) {
		t.Fatal("unexpected SSH collection")
		return "", nil
	})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/live", map[string]any{
		"server_id": server.ID, "question": "方案b", "scope": "auto", "agent": true,
		"history": []chatMessage{{Role: "user", Content: "安装 nginx"}, {Role: "assistant", Content: previous}},
	}))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "你选择了方案 B") || !strings.Contains(response.Body.String(), `"type":"done"`) {
		t.Fatalf("unexpected follow-up response: %d %s", response.Code, response.Body.String())
	}
}

func TestAgentRetriesInvalidScopeArgumentsWithoutExecutingThem(t *testing.T) {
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
			fmt.Fprint(writer, "data: {\"id\":\"r1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"bad\",\"type\":\"function\",\"function\":{\"name\":\"read_host_diagnostics\",\"arguments\":\"{\\\"scope\\\":\\\"resources\\\",\\\"command\\\":\\\"id\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n")
		case 2:
			if len(body.Messages) != 4 || body.Messages[3].ToolCallID != "bad" || !strings.Contains(body.Messages[3].Content, "未执行") {
				t.Errorf("invalid tool call was not reported to the model: %+v", body.Messages)
			}
			fmt.Fprint(writer, "data: {\"id\":\"r2\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"good\",\"type\":\"function\",\"function\":{\"name\":\"read_host_diagnostics\",\"arguments\":\"{\\\"scope\\\":\\\"resources\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n")
		case 3:
			if len(body.Messages) != 6 || body.Messages[5].ToolCallID != "good" || !strings.Contains(body.Messages[5].Content, "fixture") {
				t.Errorf("corrected tool result was not returned: %+v", body.Messages)
			}
			fmt.Fprint(writer, "data: {\"id\":\"r3\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"完成\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
		default:
			t.Error("unexpected model request")
		}
	}))
	defer gateway.Close()
	calls := 0
	err := runDiagnosticAgent(context.Background(), gateway.URL+"/v1", "fixture", "test", nil, serverRecord{}, func(_ context.Context, _ serverRecord, scope string) (string, error) {
		calls++
		if scope != "resources" {
			t.Errorf("unexpected scope: %s", scope)
		}
		return "fixture", nil
	}, func(string, string) error { return nil })
	if err != nil || calls != 1 || requests != 3 {
		t.Fatalf("unexpected result: error=%v calls=%d requests=%d", err, calls, requests)
	}
}

func TestAgentRejectsTruncatedStream(t *testing.T) {
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(writer, "data: {\"id\":\"r2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\"},\"finish_reason\":\"stop\"}]}\n\n")
	}))
	defer gateway.Close()
	_, _, err := agentRound(context.Background(), gateway.URL+"/v1", "fixture", nil, false, serverRecord{}, func(string, string) error { return nil })
	if err == nil {
		t.Fatal("stream without DONE reported success")
	}
}

func TestAgentFinalAnswerFinishReasons(t *testing.T) {
	for _, testcase := range []struct {
		name, content, finishReason, wantError string
	}{
		{name: "done without finish reason", content: "分析完成。"},
		{name: "empty answer", content: " \n", finishReason: "stop", wantError: "未返回正文"},
		{name: "filtered answer", content: "部分回答", finishReason: "content_filter", wantError: "内容过滤"},
		{name: "missing tool calls", content: "部分回答", finishReason: "tool_calls", wantError: "tool_calls"},
	} {
		t.Run(testcase.name, func(t *testing.T) {
			gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(writer, `data: {"id":"final","choices":[{"index":0,"delta":{"content":%q},"finish_reason":%q}]}`+"\n\ndata: [DONE]\n\n", testcase.content, testcase.finishReason)
			}))
			defer gateway.Close()
			err := runDiagnosticAgent(t.Context(), gateway.URL+"/v1", "fixture", "分析", nil, serverRecord{}, nil, func(string, string) error { return nil })
			if testcase.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), testcase.wantError) {
				t.Fatalf("expected %q, got %v", testcase.wantError, err)
			}
		})
	}
}

func TestAgentChatStreamsErrorsAndProgress(t *testing.T) {
	useEphemeralKey(t)
	requests := 0
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		writer.Header().Set("Content-Type", "text/event-stream")
		if requests == 1 {
			fmt.Fprint(writer, "data: {\"id\":\"r1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call1\",\"type\":\"function\",\"function\":{\"name\":\"read_host_diagnostics\",\"arguments\":\"{\\\"scope\\\":\\\"warnings\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n")
			return
		}
		fmt.Fprint(writer, "data: {\"id\":\"r2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"根据采集结果，告警数据不可用。\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer gateway.Close()
	store := &configStore{path: filepath.Join(t.TempDir(), "settings.json")}
	server := serverRecord{ID: strings.Repeat("a", 32), Address: "private.example", AccessMode: "operations"}
	if err := store.change(func(config *localConfig) error {
		config.Servers = []serverRecord{server}
		config.Model = modelConfig{Gateway: gateway.URL, Model: "fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	handler := liveChatHandler(store, func(ctx context.Context, selected serverRecord, scope string) (string, error) {
		calls++
		return "", errors.New("private error")
	})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/live", map[string]any{"server_id": server.ID, "question": "分析", "scope": "auto", "agent": true}))
	if response.Code != http.StatusOK || !response.Flushed || calls != 1 || requests != 2 || !strings.Contains(response.Body.String(), `"text":"读取告警统计","type":"tool_start"`) || !strings.Contains(response.Body.String(), `"text":"读取告警统计","type":"tool_failed"`) || !strings.Contains(response.Body.String(), "根据采集结果") || strings.Contains(response.Body.String(), `"type":"error"`) || strings.Contains(response.Body.String(), "private error") {
		t.Fatalf("unexpected agent stream: %d calls=%d body=%s", response.Code, calls, response.Body.String())
	}
}

func TestAgentSeparatesDraftsAndToolProgress(t *testing.T) {
	requests := 0
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		writer.Header().Set("Content-Type", "text/event-stream")
		if requests == 1 {
			fmt.Fprint(writer, `data: {"id":"r1","choices":[{"index":0,"delta":{"content":"<thi","reasoning_content":"private reasoning"}}]}`+"\n\n")
			fmt.Fprint(writer, `data: {"id":"r1","choices":[{"index":0,"delta":{"content":"nk>private tagged text</th"}}]}`+"\n\n")
			fmt.Fprint(writer, `data: {"id":"r1","choices":[{"index":0,"delta":{"content":"ink>重新实测。"}}]}`+"\n\n")
			fmt.Fprint(writer, "data: {\"id\":\"r1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call1\",\"type\":\"function\",\"function\":{\"name\":\"read_host_diagnostics\",\"arguments\":\"{\\\"scope\\\":\\\"resources\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n")
			return
		}
		fmt.Fprint(writer, "data: {\"id\":\"r2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"完成\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer gateway.Close()
	store := &configStore{path: filepath.Join(t.TempDir(), "settings.json")}
	server := serverRecord{ID: strings.Repeat("b", 32), Address: "fixture.example", AccessMode: "read"}
	if err := store.change(func(config *localConfig) error {
		config.Servers = []serverRecord{server}
		config.Model = modelConfig{Gateway: gateway.URL, Model: "fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	handler := liveChatHandler(store, func(context.Context, serverRecord, string) (string, error) {
		return "fixture", nil
	})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/live", map[string]any{"server_id": server.ID, "question": "分析", "scope": "auto", "agent": true}))
	body := response.Body.String()
	if response.Code != http.StatusOK || requests != 2 || strings.Contains(body, "private reasoning") || strings.Contains(body, "private tagged text") {
		t.Fatalf("unexpected Agent response: %d requests=%d body=%s", response.Code, requests, body)
	}
	for _, expected := range []string{`"type":"round"`, `"text":"重新实测。","type":"draft"`, `"text":"重新实测。","type":"draft_reset"`, `"type":"tool_start"`, `"type":"tool_done"`, `"type":"round"`, `"text":"完成","type":"draft"`, `"text":"完成","type":"delta"`, `"type":"done"`} {
		_, remaining, found := strings.Cut(body, expected)
		if !found {
			t.Fatalf("missing stream event %s in %s", expected, response.Body.String())
		}
		body = remaining
	}
}

func TestAgentSavesOnlyFinalMarkdownAfterRepeatedDrafts(t *testing.T) {
	useEphemeralKey(t)
	const opening = "重新实测，不复用上一轮的数字。"
	const finalAnswer = opening + "\n\n## 结论\n\n```bash\ndf -h\n```"
	requests := 0
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		writer.Header().Set("Content-Type", "text/event-stream")
		if requests <= 2 {
			fmt.Fprintf(writer, `data: {"id":"r%d","choices":[{"index":0,"delta":{"content":%q}}]}`+"\n\n", requests, opening)
			fmt.Fprintf(writer, `data: {"id":"r%d","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call%d","type":"function","function":{"name":"read_host_diagnostics","arguments":"{\"scope\":\"resources\"}"}}]},"finish_reason":"tool_calls"}]}`+"\n\ndata: [DONE]\n\n", requests, requests)
			return
		}
		if requests == 3 {
			fmt.Fprintf(writer, `data: {"id":"r3","choices":[{"index":0,"delta":{"content":%q},"finish_reason":"length"}]}`+"\n\ndata: [DONE]\n\n", opening+" 截断草稿。")
			return
		}
		fmt.Fprintf(writer, `data: {"id":"r4","choices":[{"index":0,"delta":{"content":%q}}]}`+"\n\n", opening)
		fmt.Fprintf(writer, `data: {"id":"r4","choices":[{"index":0,"delta":{"content":%q},"finish_reason":"stop"}]}`+"\n\ndata: [DONE]\n\n", strings.TrimPrefix(finalAnswer, opening))
	}))
	defer gateway.Close()
	store := &configStore{path: filepath.Join(t.TempDir(), "settings.json")}
	server := serverRecord{ID: strings.Repeat("d", 32), Address: "fixture.example", AccessMode: "read"}
	if err := store.change(func(config *localConfig) error {
		config.Servers = []serverRecord{server}
		config.Model = modelConfig{Gateway: gateway.URL, Model: "fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	conversations := &conversationStore{config: store}
	created := httptest.NewRecorder()
	conversationsHandler(conversations).ServeHTTP(created, localAPIRequest(http.MethodPost, "/api/chat/conversations", map[string]any{"server_id": server.ID, "action": "create"}))
	var session conversation
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &session) != nil {
		t.Fatalf("create session: %d %s", created.Code, created.Body.String())
	}
	handler := liveChatHandler(store, func(context.Context, serverRecord, string) (string, error) {
		return "fixture", nil
	})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/live", map[string]any{"server_id": server.ID, "session_id": session.ID, "revision": session.Revision, "question": "分析", "scope": "auto", "agent": true}))
	if response.Code != http.StatusOK || requests != 4 || strings.Count(response.Body.String(), `"type":"draft_reset"`) != 3 || strings.Count(response.Body.String(), `"type":"delta"`) != 1 {
		t.Fatalf("unexpected save response: %d requests=%d body=%s", response.Code, requests, response.Body.String())
	}
	saved, err := conversations.snapshot(server.ID, session.ID, session.Revision+1)
	if err != nil || len(saved.Messages) != 2 || saved.Messages[1].Content != finalAnswer {
		t.Fatalf("saved answer contains a draft or lost Markdown: %+v %v", saved.Messages, err)
	}
}

func TestAgentRejectsArbitraryCommandsAndContinuesValidCalls(t *testing.T) {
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
		if requests == 1 {
			fmt.Fprint(writer, `data: {"id":"r1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"bad","type":"function","function":{"name":"run_shell","arguments":"{\"command\":\"touch /tmp/test\"}"}},{"index":1,"id":"good","type":"function","function":{"name":"read_host_diagnostics","arguments":"{\"scope\":\"resources\"}"}}]},"finish_reason":"tool_calls"}]}`+"\n\ndata: [DONE]\n\n")
			return
		}
		if requests != 2 || len(body.Messages) != 5 || body.Messages[3].ToolCallID != "bad" || !strings.Contains(body.Messages[3].Content, "未执行") || body.Messages[4].ToolCallID != "good" || !strings.Contains(body.Messages[4].Content, "fixture") {
			t.Errorf("incorrect results for mixed tool calls: %+v", body.Messages)
		}
		fmt.Fprint(writer, "data: {\"id\":\"r2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"完成\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer gateway.Close()
	calls := 0
	err := runDiagnosticAgent(context.Background(), gateway.URL+"/v1", "fixture", "test", nil, serverRecord{}, func(_ context.Context, _ serverRecord, scope string) (string, error) {
		calls++
		if scope != "resources" {
			t.Errorf("unexpected scope: %s", scope)
		}
		return "fixture", nil
	}, func(string, string) error { return nil })
	if err != nil || calls != 1 || requests != 2 {
		t.Fatalf("unapproved tool was executed or recovery failed: %d, requests=%d, error=%v", calls, requests, err)
	}
}
