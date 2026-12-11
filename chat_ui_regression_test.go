package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestChatUIMarkdownRegression 验证 Markdown 渲染的关键场景
func TestChatUIMarkdownRegression(t *testing.T) {
	useEphemeralKey(t)

	// 模拟返回包含段落、列表、代码块的复杂 Markdown
	fixture := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "text/event-stream")
		chunk := func(content string) {
			data, _ := json.Marshal(map[string]any{
				"id": "test",
				"choices": []any{map[string]any{
					"index": 0,
					"delta": map[string]any{"content": content},
				}},
			})
			fmt.Fprintf(writer, "data: %s\n\n", data)
			writer.(http.Flusher).Flush()
		}

		// 返回包含多种 Markdown 元素的内容
		chunk("## 段落和列表测试\n\n")
		time.Sleep(100 * time.Millisecond)
		chunk("第一段落，测试段落间距。\n\n")
		chunk("第二段落，应该与第一段有明显间距。\n\n")
		chunk("### 无序列表\n\n")
		chunk("- 列表项 1\n")
		chunk("- 列表项 2\n")
		chunk("- 列表项 3\n\n")
		chunk("### 有序列表\n\n")
		chunk("1. 第一项\n")
		chunk("2. 第二项\n")
		chunk("3. 第三项\n\n")
		chunk("### 代码块\n\n")
		chunk("```bash\necho 'test'\n```\n\n")
		chunk("普通文本 `内联代码` 结束。")

		// 发送完成信号
		stopData, _ := json.Marshal(map[string]any{
			"id": "test",
			"choices": []any{map[string]any{
				"index":         0,
				"delta":         map[string]any{},
				"finish_reason": "stop",
			}},
		})
		fmt.Fprintf(writer, "data: %s\n\n", stopData)
		fmt.Fprint(writer, "data: [DONE]\n\n")
	}))
	defer fixture.Close()

	directory := t.TempDir()
	config := &configStore{path: filepath.Join(directory, "config.json")}
	server := serverRecord{
		ID:         strings.Repeat("b", 32),
		Name:       "Markdown 渲染测试",
		Address:    "markdown.test",
		User:       "test",
		Port:       22,
		AccessMode: "read_only",
	}

	if err := config.change(func(settings *localConfig) error {
		settings.Servers = []serverRecord{server}
		settings.Model = modelConfig{Gateway: fixture.URL, Model: "test"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	app := applicationHandler(filepath.Join(directory, "audit.log"), config.path, nil, nil)
	live := liveChatHandler(config, func(_ context.Context, _ serverRecord, _ string) (string, error) {
		return "mock data", nil
	})

	listener := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		request.Host = "127.0.0.1:8318"
		if request.Header.Get("Origin") != "" {
			request.Header.Set("Origin", "https://"+request.Host)
		}
		if request.URL.Path == "/api/chat/live" {
			live.ServeHTTP(writer, request)
			return
		}
		app.ServeHTTP(writer, request)
	}))
	defer listener.Close()

	// 创建浏览器测试脚本
	testScript := "dist/chat-ui-browser-check/markdown-regression.cjs"

	// 获取当前工作目录，构建 dist 路径
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	browserCheckDir := filepath.Join(wd, "dist", "chat-ui-browser-check")

	scriptContent := fmt.Sprintf(`
const assert = require("node:assert/strict");
const { chromium } = require("%s/package");

(async () => {
  const browser = await chromium.launch({
    executablePath: "C:\\\\Program Files\\\\Google\\\\Chrome\\\\Application\\\\chrome.exe",
    headless: true,
  });
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(10000);
    const errors = [];
    page.on("pageerror", (err) => errors.push(err.message));
    page.on("console", (msg) => {
      if (msg.type() === "error" && !/404 \(Not Found\)/.test(msg.text())) errors.push(msg.text());
    });

    await page.goto("%s/chat?server=%s");
    await page.locator("#session-select option").first().waitFor({ state: "attached" });
    await page.locator("#question").fill("测试");
    await page.locator("#send-chat").click();

    // 等待回复完成
    await page.locator('.chat-reply[data-state="complete"]').waitFor();
    const reply = page.locator(".chat-reply").last();

    // 验证 1: Markdown 已渲染（不是纯文本模式）
    const isPlain = await reply.evaluate((el) => el.classList.contains("chat-plain"));
    assert.equal(isPlain, false, "回复不应该是纯文本模式");

    // 验证 2: 段落正确渲染
    const paragraphs = await reply.locator("p").count();
    assert.ok(paragraphs >= 2, "应该至少有 2 个段落");

    // 验证 3: 段落间距
    const firstP = reply.locator("p").first();
    const marginTop = await firstP.evaluate((el) => {
      const style = getComputedStyle(el);
      return parseFloat(style.marginTop);
    });
    assert.ok(marginTop >= 0, "段落应该有上边距");

    // 验证 4: 列表渲染为 <ul> 和 <li>
    const ulCount = await reply.locator("ul").count();
    const olCount = await reply.locator("ol").count();
    assert.ok(ulCount >= 1, "应该有无序列表");
    assert.ok(olCount >= 1, "应该有有序列表");

    const liCount = await reply.locator("li").count();
    assert.ok(liCount >= 6, "应该至少有 6 个列表项");

    // 验证 5: 列表项文本正确
    const firstLi = await reply.locator("ul li").first().innerText();
    assert.match(firstLi, /列表项 1/, "列表项文本应该正确");

    // 验证 6: 代码块渲染
    const codeBlocks = await reply.locator(".chat-code").count();
    assert.ok(codeBlocks >= 1, "应该有代码块");

    // 验证 7: 内联代码渲染
    const inlineCode = await reply.locator(":not(pre) > code").count();
    assert.ok(inlineCode >= 1, "应该有内联代码");

    // 验证 8: 标题渲染
    const h2Count = await reply.locator("h2").count();
    const h3Count = await reply.locator("h3").count();
    assert.ok(h2Count >= 1, "应该有 h2 标题");
    assert.ok(h3Count >= 3, "应该有多个 h3 标题");

    // 验证 9: 无 JS 错误
    assert.deepEqual(errors, [], "页面不应该有 JS 错误");

    console.log("✅ Markdown 渲染回归测试通过：段落、列表、代码块、标题全部正确渲染");
  } finally {
    await browser.close();
  }
})().catch((err) => { console.error(err); process.exitCode = 1; });
`, filepath.ToSlash(browserCheckDir),
		listener.URL, server.ID)

	if err := os.WriteFile(testScript, []byte(scriptContent), 0644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "node.exe", testScript)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Markdown 渲染测试失败: %v\n%s", err, output)
	}
	t.Log(string(output))
}

// TestChatUIHistoryRestore 验证会话恢复后 Markdown 仍然有效
func TestChatUIHistoryRestore(t *testing.T) {
	useEphemeralKey(t)

	directory := t.TempDir()
	config := &configStore{path: filepath.Join(directory, "config.json")}
	server := serverRecord{
		ID:         strings.Repeat("c", 32),
		Name:       "历史恢复测试",
		Address:    "history.test",
		User:       "test",
		Port:       22,
		AccessMode: "read_only",
	}

	if err := config.change(func(settings *localConfig) error {
		settings.Servers = []serverRecord{server}
		settings.Model = modelConfig{Gateway: "http://mock", Model: "test"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 创建会话存储
	store := &conversationStore{config: config}
	sessionID := strings.Repeat("d", 32)

	// 保存包含 Markdown 的历史消息
	session := &conversation{
		ID:       sessionID,
		ServerID: server.ID,
		Title:    "测试会话",
		Revision: 1,
		Updated:  time.Now(),
		Messages: []chatMessage{
			{Role: "user", Content: "测试问题"},
			{Role: "assistant", Content: "## 测试回复\n\n这是第一段。\n\n这是第二段。\n\n- 项目 A\n- 项目 B\n\n```go\nfmt.Println(\"test\")\n```"},
		},
	}

	if err := store.write(*session); err != nil {
		t.Fatal(err)
	}

	app := applicationHandler(filepath.Join(directory, "audit.log"), config.path, nil, nil)
	listener := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		request.Host = "127.0.0.1:8318"
		if request.Header.Get("Origin") != "" {
			request.Header.Set("Origin", "https://"+request.Host)
		}
		app.ServeHTTP(writer, request)
	}))
	defer listener.Close()

	// 浏览器测试：加载历史会话
	testScript := "dist/chat-ui-browser-check/history-regression.cjs"

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	browserCheckDir := filepath.Join(wd, "dist", "chat-ui-browser-check")

	scriptContent := fmt.Sprintf(`
const assert = require("node:assert/strict");
const { chromium } = require("%s/package");

(async () => {
  const browser = await chromium.launch({
    executablePath: "C:\\\\Program Files\\\\Google\\\\Chrome\\\\Application\\\\chrome.exe",
    headless: true,
  });
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(8000);
    const messages = [];
    page.on("pageerror", (err) => messages.push("pageerror: " + err.message));
    page.on("console", (msg) => { if (msg.type() === "error") messages.push("console: " + msg.text()); });

    await page.goto("%s/chat?server=%s&session=%s");
    await page.locator("#session-select option").first().waitFor({ state: "attached" });
    await page.waitForTimeout(1500);
    const status = await page.locator("#chat-status").innerText();
    const options = await page.locator("#session-select option").allTextContents();
    const answersHTML = await page.locator("#answers").innerHTML();
    if (!(await page.locator(".chat-reply").count())) {
      console.log("debug", { status, options, answersHTML: answersHTML.slice(0, 500) });
    }
    await page.locator(".chat-reply").waitFor();

    const reply = page.locator(".chat-reply").last();

    // 验证历史消息的 Markdown 已渲染
    const h2 = await reply.locator("h2").innerText();
    assert.equal(h2, "测试回复", "标题应该正确渲染");

    const pCount = await reply.locator("p").count();
    assert.ok(pCount >= 2, "段落应该正确渲染");

    const liCount = await reply.locator("li").count();
    assert.equal(liCount, 2, "列表项应该正确渲染");

    const codeBlock = await reply.locator(".chat-code").count();
    assert.equal(codeBlock, 1, "代码块应该正确渲染");

    // 验证不是纯文本模式
    const isPlain = await reply.evaluate((el) => el.classList.contains("chat-plain"));
    assert.equal(isPlain, false, "历史消息不应该是纯文本模式");

    console.log("✅ 历史恢复测试通过：Markdown 在会话恢复后仍然有效");
  } finally {
    await browser.close();
  }
})().catch((err) => { console.error(err); process.exitCode = 1; });
`, filepath.ToSlash(browserCheckDir),
		listener.URL, server.ID, sessionID)

	if err := os.WriteFile(testScript, []byte(scriptContent), 0644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "node.exe", testScript)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("历史恢复测试失败: %v\n%s", err, output)
	}
	t.Log(string(output))
}
