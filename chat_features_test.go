package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func chatFixtureChunk(writer http.ResponseWriter, id, text, reason string, calls []any, complete bool) {
	delta := map[string]any{"content": text}
	if len(calls) > 0 {
		delta["tool_calls"] = calls
	}
	data, _ := json.Marshal(map[string]any{"id": id, "choices": []any{map[string]any{
		"index": 0, "delta": delta, "finish_reason": reason,
	}}})
	fmt.Fprintf(writer, "data: %s\n\n", data)
	if complete {
		fmt.Fprint(writer, "data: [DONE]\n\n")
	}
}

func TestAgentBrowserRoundReplayAndFinalExtraction(t *testing.T) {
	useEphemeralKey(t)
	modelCalls := 0
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		modelCalls++
		var payload struct {
			Messages []struct {
				Role string `json:"role"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Error(err)
			return
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		if len(payload.Messages) > 0 && payload.Messages[0].Role == "system" && len(payload.Messages) == 2 && modelCalls > 3 {
			chatFixtureChunk(writer, "extract", `{"groups":[{"label":"待执行","ids":[1]}]}`, "stop", nil, true)
			return
		}
		switch modelCalls {
		case 1:
			chatFixtureChunk(writer, "first", "第一轮已确认容量。", "tool_calls", []any{chatFixtureCall(0, "resources", diagnosticToolName, `{"scope":"resources"}`)}, true)
		case 2:
			chatFixtureChunk(writer, "second", "第二轮核对告警。", "tool_calls", []any{chatFixtureCall(0, "warnings", diagnosticToolName, `{"scope":"warnings"}`)}, true)
		case 3:
			chatFixtureChunk(writer, "final", "检查完成。\n\n```bash veilbridge-execute\nprintf '%s\\n' '最终结果'\n```", "stop", nil, true)
		default:
			t.Errorf("unexpected gateway call %d", modelCalls)
		}
	}))
	defer gateway.Close()
	directory := t.TempDir()
	config := &configStore{path: filepath.Join(directory, "config.json")}
	server := serverRecord{ID: strings.Repeat("e", 32), Name: "browser fixture", Address: "fixture.example", User: "fixture", Port: 22, AccessMode: "operations"}
	if err := config.change(func(settings *localConfig) error {
		settings.Servers = []serverRecord{server}
		settings.Model = modelConfig{Gateway: gateway.URL, Model: "fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	app := applicationHandler(filepath.Join(directory, "audit.log"), config.path, nil, nil)
	chat := liveChatWithStore(&conversationStore{config: config}, func(context.Context, serverRecord, string) (string, error) { return "fixture", nil })
	listener := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		request.Host = "127.0.0.1:8318"
		if request.Header.Get("Origin") != "" {
			request.Header.Set("Origin", "https://"+request.Host)
		}
		if request.URL.Path == "/api/chat/live" {
			chat.ServeHTTP(writer, request)
			return
		}
		app.ServeHTTP(writer, request)
	}))
	defer listener.Close()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	playwright, _ := json.Marshal(filepath.ToSlash(filepath.Join(wd, "dist", "chat-ui-browser-check", "package")))
	address, _ := json.Marshal(listener.URL + "/chat?server=" + server.ID)
	script := fmt.Sprintf(`
const assert = require("node:assert/strict");
const { chromium } = require(%s);
(async () => {
  const browser = await chromium.launch({executablePath: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", headless: true});
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(10000);
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.goto(%s);
    await page.locator("#question").fill("分析目标");
    await page.locator("#send-chat:not([disabled])").click();
    try { await page.locator('.chat-reply[data-state="complete"]').waitFor(); }
    catch (error) { console.log("chat-status", await page.locator("#chat-status").innerText(), "answers", await page.locator("#answers").innerText(), "errors", errors); throw error; }
    const trace = page.locator(".chat-trace").first();
    await trace.locator(":scope > summary").click();
    const rounds = trace.locator(".chat-round");
    assert.equal(await rounds.count(), 3);
    await rounds.nth(0).locator(":scope > summary").click();
    assert.match(await rounds.nth(0).innerText(), /第一轮已确认容量/);
    await rounds.nth(1).locator(":scope > summary").click();
    assert.match(await rounds.nth(1).innerText(), /第二轮核对告警/);
    await rounds.nth(0).locator(":scope > summary").click();
    await rounds.nth(0).locator(":scope > summary").click();
    assert.match(await rounds.nth(0).innerText(), /第一轮已确认容量/);
    await page.locator("#extract-commands:not([disabled])").click();
    await page.waitForFunction(() => document.querySelector("#exec-command").value.includes("最终结果"));
    assert.equal(await page.locator("#exec-command").inputValue(), "printf '%%s\\n' '最终结果'\n");
    const oldSession = await page.locator("#session-select").inputValue();
    await page.reload();
    await page.locator(".chat-trace > summary").first().click();
    await page.locator(".chat-round").first().locator(":scope > summary").click();
    await page.waitForFunction(() => document.querySelector(".chat-round")?.innerText.includes("第一轮已确认容量"));
    await page.locator(".chat-round").first().locator(":scope > summary").click();
    await page.locator(".chat-round").first().locator(":scope > summary").click();
    assert.match(await page.locator(".chat-round").first().innerText(), /第一轮已确认容量/);
    await page.locator("#extract-commands:not([disabled])").click();
    await page.waitForFunction(() => document.querySelector("#exec-command").value.includes("最终结果"));
    await page.locator("#session-new").click();
    await page.waitForFunction(old => document.querySelector("#session-select").value !== old, oldSession);
    assert.equal(await page.locator("#extract-commands").isDisabled(), true);
    await page.locator("#session-select").selectOption(oldSession);
    await page.locator("#extract-commands:not([disabled])").waitFor();
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
`, playwright, address)
	scriptPath := filepath.Join(wd, "dist", "chat-ui-browser-check", "agent-rounds-regression.cjs")
	if err := os.WriteFile(scriptPath, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "node.exe", scriptPath).CombinedOutput()
	if err != nil {
		t.Fatalf("browser regression: %v\n%s", err, output)
	}
	if modelCalls != 5 {
		t.Fatalf("unexpected model calls: %d", modelCalls)
	}
}

func chatFixtureCall(index int, id, name, arguments string) any {
	return map[string]any{"index": index, "id": id, "type": "function", "function": map[string]string{"name": name, "arguments": arguments}}
}

func TestInterruptedAgentRoundsRecoverIndependentlyOfFinalReply(t *testing.T) {
	useEphemeralKey(t)
	requests := 0
	progress := "本轮真实记录\n\n" + strings.Repeat("已收到数据。", 80)
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		writer.Header().Set("Content-Type", "text/event-stream")
		switch requests {
		case 1:
			chatFixtureChunk(writer, "round-1", "<think>fixture-private-thought</think>"+progress, "tool_calls", []any{
				chatFixtureCall(0, "resources", diagnosticToolName, `{"scope":"resources"}`),
			}, true)
		case 2:
			chatFixtureChunk(writer, "round-2", "", "tool_calls", []any{
				chatFixtureCall(0, "warnings", diagnosticToolName, `{"scope":"warnings"}`),
			}, true)
		case 3:
			chatFixtureChunk(writer, "round-3", "连接中断的草稿", "stop", nil, false)
		default:
			t.Error("unexpected gateway request")
		}
	}))
	defer gateway.Close()
	config := &configStore{path: filepath.Join(t.TempDir(), "config.json")}
	server := serverRecord{ID: strings.Repeat("a", 32), Address: "fixture.example", AccessMode: "operations"}
	other := serverRecord{ID: strings.Repeat("b", 32), Address: "other.example", AccessMode: "operations"}
	if err := config.change(func(settings *localConfig) error {
		settings.Servers = []serverRecord{server, other}
		settings.Model = modelConfig{Gateway: gateway.URL, Model: "fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	store := &conversationStore{config: config}
	session := conversation{ID: strings.Repeat("c", 32), ServerID: server.ID, Title: "fixture", Revision: 1,
		Messages: []chatMessage{{Role: "user", Content: "上次问题"}, {Role: "assistant", Content: "```bash veilbridge-execute\nuptime\n```"}}}
	if err := store.write(session); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	liveChatWithStore(store, func(_ context.Context, _ serverRecord, scope string) (string, error) {
		if scope == "warnings" {
			return "", errors.New("fixture denied")
		}
		return "fixture-raw-output", nil
	}).ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/live", map[string]any{
		"server_id": server.ID, "session_id": session.ID, "revision": session.Revision, "question": "现在的问题", "scope": "auto", "agent": true,
	}))
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"type":"error"`) || strings.Contains(response.Body.String(), `"type":"done"`) ||
		strings.Contains(response.Body.String(), "fixture-private-thought") {
		t.Fatalf("unexpected live stream: %d %s", response.Code, response.Body.String())
	}
	restarted := applicationHandler("", config.path, nil, nil)
	get := func(path string) *httptest.ResponseRecorder {
		result := httptest.NewRecorder()
		restarted.ServeHTTP(result, localAPIRequest(http.MethodGet, path, nil))
		return result
	}
	response = get("/api/chat/conversations?server_id=" + server.ID + "&id=" + session.ID)
	var history struct {
		Messages []chatMessage `json:"messages"`
		Runs     []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"runs"`
	}
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &history) != nil || len(history.Messages) != 2 || len(history.Runs) != 1 || history.Runs[0].Status != "failed" {
		t.Fatalf("missing interrupted run after restart: %d %s", response.Code, response.Body.String())
	}
	params := url.Values{"server_id": {server.ID}, "session_id": {session.ID}, "run_id": {history.Runs[0].ID}}
	response = get("/api/chat/rounds?" + params.Encode())
	var rounds []int
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &rounds) != nil || fmt.Sprint(rounds) != "[1 2]" {
		t.Fatalf("incorrect archived rounds: %d %s", response.Code, response.Body.String())
	}
	params.Set("round", "1")
	response = get("/api/chat/rounds?" + params.Encode())
	var round struct {
		Text  string `json:"text"`
		Tools []struct {
			Status string `json:"status"`
		} `json:"tools"`
	}
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &round) != nil || round.Text != progress || len(round.Tools) != 1 || round.Tools[0].Status != "returned" || strings.Contains(response.Body.String(), "fixture-raw-output") {
		t.Fatalf("incomplete or unsafe archived round: %d %s", response.Code, response.Body.String())
	}
	params.Set("round", "2")
	response = get("/api/chat/rounds?" + params.Encode())
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &round) != nil || round.Text != "" || len(round.Tools) != 1 || round.Tools[0].Status != "failed" {
		t.Fatalf("tool-only round was lost: %d %s", response.Code, response.Body.String())
	}
	params.Set("server_id", other.ID)
	if response := get("/api/chat/rounds?" + params.Encode()); response.Code != http.StatusNotFound {
		t.Fatalf("cross-server round access status: %d", response.Code)
	}
	response = httptest.NewRecorder()
	restarted.ServeHTTP(response, localAPIRequest(http.MethodPost, "/api/chat/commands", map[string]any{
		"server_id": server.ID, "session_id": session.ID, "revision": session.Revision, "reply_id": 1,
	}))
	if response.Code != http.StatusConflict || requests != 3 {
		t.Fatalf("interrupted turn fell back to old answer: %d %s; requests=%d", response.Code, response.Body.String(), requests)
	}
	if err := filepath.WalkDir(filepath.Dir(config.path), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if strings.Contains(string(data), "本轮真实记录") || strings.Contains(string(data), "fixture-raw-output") || strings.Contains(string(data), "fixture-private-thought") {
			t.Error("round data stored in plaintext")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAgentChecklistRetainsUserChoiceAndGroundsEvidence(t *testing.T) {
	const question = "选方案 B，请查磁盘占用和告警"
	requests := 0
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		var body struct{ Messages []agentMessage }
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		if len(body.Messages) < 4 || body.Messages[3].Content != question || !strings.Contains(body.Messages[2].Content, "方案 B") {
			t.Error("original goal or chosen plan missing from model context")
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		switch requests {
		case 1:
			chatFixtureChunk(writer, "plan", "", "tool_calls", []any{
				chatFixtureCall(0, "plan", "track_diagnostic_checks", `{"checks":[{"item":"磁盘占用"},{"item":"告警"}]}`),
				chatFixtureCall(1, "disk", diagnosticToolName, `{"scope":"resources"}`),
				chatFixtureCall(2, "warnings", diagnosticToolName, `{"scope":"warnings"}`),
			}, true)
		case 2:
			if !strings.Contains(body.Messages[0].Content, "读取资源") || !strings.Contains(body.Messages[0].Content, "读取告警统计") {
				t.Error("real outcomes missing from the checklist context")
			}
			chatFixtureChunk(writer, "associate", "", "tool_calls", []any{
				chatFixtureCall(0, "associate", "track_diagnostic_checks", `{"checks":[{"item":"磁盘占用","evidence":[1]},{"item":"告警","evidence":[2]}]}`),
			}, true)
		case 3:
			if !strings.Contains(body.Messages[0].Content, "磁盘占用：已有证据") || !strings.Contains(body.Messages[0].Content, "告警：采集受阻") {
				t.Error("checklist does not distinguish returned evidence from failed queries")
			}
			chatFixtureChunk(writer, "final", "磁盘有实测数据，告警采集失败。", "stop", nil, true)
		default:
			t.Error("unexpected additional model call")
		}
	}))
	defer gateway.Close()
	err := runDiagnosticAgent(context.Background(), gateway.URL+"/v1", "fixture", question,
		[]chatMessage{{Role: "user", Content: "给出方案"}, {Role: "assistant", Content: "方案 B 查看磁盘和告警"}}, serverRecord{},
		func(_ context.Context, _ serverRecord, scope string) (string, error) {
			if scope == "warnings" {
				return "", errors.New("fixture denied")
			}
			return "fixture measured value", nil
		}, func(string, string) error { return nil })
	if err != nil || requests != 3 {
		t.Fatalf("diagnosis did not complete: requests=%d err=%v", requests, err)
	}
}

func TestDiagnosticChecklistRejectsFabricatedEvidenceAndReportsPartial(t *testing.T) {
	tracker := diagnosticChecklist{}
	tracker.record("磁盘查询", "tool_partial")
	if !strings.Contains(tracker.update(`{"checks":[{"item":"磁盘占用","evidence":[2]}]}`), "未更新") || len(tracker.checks) != 0 {
		t.Fatal("invented evidence accepted")
	}
	if !strings.Contains(tracker.update(`{"checks":[{"item":"磁盘占用","evidence":[1]}]}`), "已记录") || !strings.Contains(tracker.context(), "部分覆盖") {
		t.Fatal("partial query was reported as complete")
	}
	for _, result := range []string{`{"status":"permission_denied"}`, `{"partial":true}`, `{"truncated":true}`, `{"exit_code":1}`, `{"status":"ok","data":{"exit_code":2}}`} {
		if !diagnosticResultPartial(result) {
			t.Fatalf("partial result classified as complete: %s", result)
		}
	}
	if diagnosticResultPartial(`{"status":"ok","partial":false,"data":{"exit_code":0}}`) {
		t.Fatal("successful query classified as partial")
	}
}

func TestAgentRunConcurrencyAndFinalRoundRecovery(t *testing.T) {
	useEphemeralKey(t)
	config := &configStore{path: filepath.Join(t.TempDir(), "config.json")}
	store := &conversationStore{config: config}
	serverID := strings.Repeat("4", 32)
	session := conversation{ID: strings.Repeat("5", 32), ServerID: serverID}
	other := conversation{ID: strings.Repeat("6", 32), ServerID: serverID}
	if err := store.write(session); err != nil {
		t.Fatal(err)
	}
	if err := store.write(other); err != nil {
		t.Fatal(err)
	}
	recorder, err := store.startRun(session, "问题")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.startRun(session, "并发问题"); !errors.Is(err, errConversationConflict) {
		t.Fatalf("same-session concurrent run accepted: %v", err)
	}
	otherRecorder, err := store.startRun(other, "另一会话")
	if err != nil {
		t.Fatal(err)
	}
	if err := otherRecorder.finish("failed", 0); err != nil {
		t.Fatal(err)
	}
	for _, event := range [][2]string{{"round", "第 1 轮"}, {"draft", "完整公开内容"}, {"draft_reset", ""}, {"round", "第 2 轮"}, {"draft", "最终答复"}, {"delta", "最终答复"}} {
		if err := recorder.receive(event[0], event[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := recorder.commitFinal(); err != nil {
		t.Fatal(err)
	}
	if err := store.saveTurn(&session, "问题", "最终答复"); err != nil {
		t.Fatal(err)
	}
	if err := recorder.finish("completed", 1); err != nil {
		t.Fatal(err)
	}
	runs, err := store.listRuns(serverID, session.ID)
	if err != nil || len(runs) != 1 || runs[0].Status != "completed" || runs[0].RoundCount != 2 {
		t.Fatalf("completed run lost: %+v %v", runs, err)
	}
	if err := store.deleteRuns(serverID, session.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(store.runDirectory(serverID, session.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted session run data remains: %v", err)
	}
}

func TestCommandExtractionPreservesSourcesAndFailsClosed(t *testing.T) {
	reply := "示例：`df -h`\n\n```bash\necho '中文'\necho '中文'\n```\n"
	sources := commandSources(reply)
	if len(sources) != 2 || sources[0].Script != "df -h" || sources[1].Script != "echo '中文'\necho '中文'\n" {
		t.Fatalf("source candidates changed: %+v", sources)
	}
	if err := validExtractedScript("printf '%s\\n' '中文'\ncat <<'EOF'\n中文\nEOF\n"); err != nil {
		t.Fatal(err)
	}
	for _, script := range []string{"", "echo 'unterminated", strings.Repeat("x", 8193)} {
		if validExtractedScript(script) == nil {
			t.Fatalf("invalid script was accepted: %q", script[:min(len(script), 30)])
		}
	}
	if _, err := extractCommandGroups(context.Background(), "", "", "只有普通描述。"); err == nil {
		t.Fatal("missing model settings were accepted")
	}
}

func TestCommandExtractionValidatesUnformattedReplySources(t *testing.T) {
	for _, fixture := range []struct {
		name      string
		reply     string
		selection string
		want      string
		wantError bool
	}{
		{name: "plain commands", reply: "建议运行：\n- sudo systemctl enable nginx\n- systemctl is-enabled nginx，确认状态。", selection: `{"groups":[{"label":"启用服务","fragments":["sudo systemctl enable nginx","systemctl is-enabled nginx"]}]}`, want: "sudo systemctl enable nginx\nsystemctl is-enabled nginx"},
		{name: "mixed formatting", reply: "先执行 `df -h`。\n再执行 du -x -d1 /var 查看分布。", selection: `{"groups":[{"label":"查询","fragments":["df -h","du -x -d1 /var"]}]}`, want: "df -h\ndu -x -d1 /var"},
		{name: "repeated commands", reply: "printf '中文'\nsleep 1\nprintf '中文'", selection: `{"groups":[{"label":"重复采样","fragments":["printf '中文'","sleep 1","printf '中文'"]}]}`, want: "printf '中文'\nsleep 1\nprintf '中文'"},
		{name: "multiline command", reply: "运行以下完整脚本：\ncat <<'EOF'\n中文\nEOF\n", selection: `{"groups":[{"label":"脚本","fragments":["cat <<'EOF'\n中文\nEOF\n"]}]}`, want: "cat <<'EOF'\n中文\nEOF\n"},
		{name: "no commands", reply: "所有检查已经完成。", selection: `{"groups":[]}`},
		{name: "invented command", reply: "先查看服务状态。", selection: `{"groups":[{"label":"编造","fragments":["sudo systemctl restart nginx"]}]}`, wantError: true},
		{name: "wrong order", reply: "先 df -h，再 uptime。", selection: `{"groups":[{"label":"乱序","fragments":["uptime","df -h"]}]}`, wantError: true},
		{name: "reused occurrence", reply: "只运行一次 df -h。", selection: `{"groups":[{"label":"重复","fragments":["df -h","df -h"]}]}`, wantError: true},
		{name: "ambiguous source", reply: "运行 `df -h`。", selection: `{"groups":[{"label":"混合来源","ids":[1],"fragments":["df -h"]}]}`, wantError: true},
		{name: "empty fragment", reply: "查看 df -h。", selection: `{"groups":[{"label":"空片段","fragments":[""]}]}`, wantError: true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			requests := 0
			gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				requests++
				writer.Header().Set("Content-Type", "text/event-stream")
				chatFixtureChunk(writer, "extract", fixture.selection, "stop", nil, true)
			}))
			defer gateway.Close()
			groups, err := extractCommandGroups(context.Background(), gateway.URL+"/v1", "fixture", fixture.reply)
			if fixture.wantError {
				if err == nil {
					t.Fatalf("invalid model selection was accepted: %+v", groups)
				}
				return
			}
			if err != nil || requests != 1 {
				t.Fatalf("extraction failed: requests=%d err=%v", requests, err)
			}
			if fixture.want == "" {
				if len(groups) != 0 {
					t.Fatalf("ordinary reply produced commands: %+v", groups)
				}
			} else if len(groups) != 1 || groups[0].Script != fixture.want {
				t.Fatalf("reply sources changed: %+v", groups)
			}
		})
	}
}

func TestAgentContextCompressionKeepsGoalAndRecentEvidence(t *testing.T) {
	requests := 0
	gateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		var payload struct{ Messages []chatMessage }
		if json.NewDecoder(request.Body).Decode(&payload) != nil || len(payload.Messages) != 2 || !strings.Contains(payload.Messages[1].Content, "目标 B") || !strings.Contains(payload.Messages[1].Content, "旧证据") {
			t.Error("compression did not receive original goal and old evidence")
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		chatFixtureChunk(writer, "summary", "旧证据已核实；另有一个权限不足。", "stop", nil, true)
	}))
	defer gateway.Close()
	messages := []agentMessage{
		{Role: "system", Content: "系统规则"},
		{Role: "user", Content: "用户此前选择 B"},
		{Role: "assistant", Content: "方案 B"},
		{Role: "user", Content: "目标 B"},
		{Role: "assistant", ToolCalls: []agentToolCall{{ID: "old", Type: "function"}}},
		{Role: "tool", ToolCallID: "old", Content: "旧证据"},
		{Role: "assistant", ToolCalls: []agentToolCall{{ID: "recent", Type: "function"}}},
		{Role: "tool", ToolCallID: "recent", Content: "最近证据"},
	}
	compacted, changed, err := compactAgentContext(context.Background(), gateway.URL+"/v1", "fixture", messages, "目标 B", diagnosticChecklist{})
	if err != nil || !changed || requests != 1 || len(compacted) != 7 || compacted[3].Content != "目标 B" ||
		!strings.Contains(compacted[4].Content, "权限不足") || compacted[5].ToolCalls[0].ID != "recent" || compacted[6].Content != "最近证据" {
		t.Fatalf("invalid compacted context: %+v changed=%v err=%v", compacted, changed, err)
	}
}

func TestSavedAgentRunRecoversAfterMetadataWriteFailure(t *testing.T) {
	useEphemeralKey(t)
	config := &configStore{path: filepath.Join(t.TempDir(), "config.json")}
	store := &conversationStore{config: config}
	session := conversation{ID: strings.Repeat("8", 32), ServerID: strings.Repeat("9", 32)}
	if err := store.write(session); err != nil {
		t.Fatal(err)
	}
	recorder, err := store.startRun(session, "可靠保存")
	if err != nil {
		t.Fatal(err)
	}
	if err := recorder.receive("round", "第 1 轮"); err != nil {
		t.Fatal(err)
	}
	if err := recorder.receive("delta", "最终结果"); err != nil {
		t.Fatal(err)
	}
	if err := recorder.commitFinal(); err != nil {
		t.Fatal(err)
	}
	if err := store.saveTurn(&session, "可靠保存", "最终结果"); err != nil {
		t.Fatal(err)
	}
	runs, err := (&conversationStore{config: config}).listRuns(session.ServerID, session.ID)
	if err != nil || len(runs) != 1 {
		t.Fatalf("saving run missing: %+v %v", runs, err)
	}
	reconcileChatRuns(session, runs)
	if runs[0].Status != "completed" || runs[0].ReplyID != 1 || runs[0].RoundCount != 1 {
		t.Fatalf("saved answer was not recovered: %+v", runs[0])
	}
	if _, err := (&conversationStore{config: config}).currentExtractReply(session.ServerID, session.ID, session.Revision, 1); err != nil {
		t.Fatalf("saved final reply remained blocked: %v", err)
	}
}
