"use strict";

let chatMarkdown = null;

function initializeChatMarkdown() {
  if (!window.markdownit) {
    console.warn("markdown-it 未加载，回退到纯文本模式");
    return;
  }
  chatMarkdown = window.markdownit({ html: false, breaks: true });
  const escape = chatMarkdown.utils.escapeHtml;
  const renderCodeBlock = (source, language, complete) => {
    const highlighter = window.hljs;
    const code = complete && source.length <= 16 * 1024 && language && highlighter?.getLanguage(language)
      ? highlighter.highlight(source, { language, ignoreIllegals: true }).value
      : escape(source);
    const copy = complete ? '<button type="button" class="chat-copy-code" data-copy-code>复制代码</button>' : "";
    return `<div class="chat-code"><div class="chat-code-head"><span>${escape(language || "纯文本")}</span>${copy}</div><pre tabindex="0"><code class="hljs">${code}</code></pre></div>\n`;
  };

  chatMarkdown.renderer.rules.fence = (tokens, index, options, env) => {
    const token = tokens[index];
    const language = chatMarkdown.utils.unescapeAll(token.info).trim().split(/\s+/, 1)[0];
    return renderCodeBlock(token.content, language, env.complete);
  };
  chatMarkdown.renderer.rules.code_block = (tokens, index, options, env) => renderCodeBlock(tokens[index].content, "", env.complete);
  chatMarkdown.renderer.rules.image = (tokens, index) => {
    const token = tokens[index];
    const source = token.attrGet("src") || "";
    const description = token.content || "AI 回复中的图片";
    if (!/^https:\/\//i.test(source)) return `<span class="chat-image-blocked">${escape(description)}（仅支持 HTTPS 图片）</span>`;
    return `<span class="chat-image-placeholder"><span>${escape(description)}（外部图片尚未加载）</span><button type="button" class="chat-load-image" data-image-url="${escape(source)}" data-image-alt="${escape(description)}">加载图片</button></span>`;
  };
  chatMarkdown.validateLink = (url) => /^https?:\/\//i.test(url);
  for (const cell of ["th_open", "td_open"]) {
    chatMarkdown.renderer.rules[cell] = (tokens, index, options, env, renderer) => {
      const token = tokens[index];
      const style = token.attrIndex("style");
      if (style !== -1) {
        const align = token.attrs.splice(style, 1)[0][1].split(":")[1];
        if (["left", "center", "right"].includes(align)) token.attrSet("data-align", align);
      }
      return renderer.renderToken(tokens, index, options);
    };
  }
  chatMarkdown.renderer.rules.link_open = (tokens, index, options, env, renderer) => {
    tokens[index].attrSet("target", "_blank");
    tokens[index].attrSet("rel", "noopener noreferrer");
    return renderer.renderToken(tokens, index, options);
  };
}

// 确保依赖库加载完成后再初始化
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initializeChatMarkdown);
} else {
  initializeChatMarkdown();
}

function renderChatReply(element, text, complete = true) {
  element.classList.toggle("chat-plain", !chatMarkdown);
  if (!text.trim() || !chatMarkdown) element.textContent = text.trim() ? text : "";
  else element.innerHTML = chatMarkdown.render(text, { complete });
}

async function copyChatCode(event) {
  const button = event.target.closest("button[data-copy-code]");
  if (!button) return;
  const source = button.closest(".chat-code").querySelector("pre code").textContent;
  try {
    await navigator.clipboard.writeText(source);
    button.textContent = "已复制";
  } catch {
    button.textContent = "请选中文本复制";
  }
}

function loadChatImage(event) {
  const button = event.target.closest("button[data-image-url]");
  if (!button) return;
  let url;
  try {
    url = new URL(button.dataset.imageUrl);
  } catch {
    button.textContent = "图片链接无效";
    return;
  }
  if (url.protocol !== "https:") {
    button.textContent = "仅支持 HTTPS 图片";
    return;
  }
  const image = document.createElement("img");
  image.alt = button.dataset.imageAlt || "AI 回复中的图片";
  image.loading = "lazy";
  image.decoding = "async";
  image.referrerPolicy = "no-referrer";
  image.addEventListener("error", () => {
    const placeholder = document.createElement("span");
    placeholder.className = "chat-image-blocked";
    placeholder.textContent = `${image.alt}（图片加载失败）`;
    image.replaceWith(placeholder);
  }, { once: true });
  const placeholder = button.closest(".chat-image-placeholder");
  placeholder.replaceChildren(image);
  image.src = url.href;
}

function chatElapsed(milliseconds) {
  const seconds = Math.floor(milliseconds / 1000);
  if (seconds < 1) return "<1 秒";
  if (seconds < 60) return `${seconds} 秒`;
  return `${Math.floor(seconds / 60)} 分 ${seconds % 60} 秒`;
}

function createChatTrace() {
  const details = document.querySelector("#chat-trace-template").content.firstElementChild.cloneNode(true);
  const summary = details.querySelector(".chat-trace-meta");
  const steps = details.querySelector(".chat-trace-list");
  const started = performance.now();
  let current;
  let activeTool;
  let rounds = 0;
  let queries = 0;
  let restored = false;
  let state = "进行中";
  const timer = window.setInterval(refresh, 1000);

  function refresh() {
    const activity = restored ? "已保存记录" : `${queries} 次查询 · ${chatElapsed(performance.now() - started)}`;
    const label = `${state} · ${rounds} 轮 · ${activity}`;
    if (summary.textContent !== label) summary.textContent = label;
  }

  function setToolState(tool, result) {
    tool.dataset.state = result;
    tool.querySelector(".chat-trace-mark").textContent = {
      running: "进行中", returned: "已返回", failed: "失败", partial: "部分返回", skipped: "未执行", stopped: "已停止",
    }[result] || result;
  }

  function addTool(label, result = "running") {
    if (!current) return null;
    const tool = document.createElement("li");
    const mark = document.createElement("span");
    const text = document.createElement("span");
    const time = document.createElement("span");
    mark.className = "chat-trace-mark";
    time.className = "chat-trace-time";
    text.textContent = label;
    tool.append(mark, text, time);
    tool.dataset.started = String(performance.now());
    current.tools.append(tool);
    setToolState(tool, result);
    queries++;
    return tool;
  }

  function beginRound(number) {
    const row = document.createElement("li");
    const round = document.createElement("details");
    const heading = document.createElement("summary");
    const body = document.createElement("div");
    const tools = document.createElement("ul");
    round.className = "chat-round";
    heading.textContent = `第 ${number} 轮 · 进行中`;
    body.className = "chat-round-text chat-reply";
    body.textContent = "本轮尚无公开文字回复。";
    tools.className = "chat-round-tools";
    round.append(heading, body, tools);
    row.append(round);
    steps.append(row);
    current = { round, heading, body, tools, text: "", number, started: performance.now(), modelElapsed: null };
    rounds++;
  }

  function finishRound(result = "done", final = false) {
    if (!current) return;
    const duration = current.modelElapsed ?? (performance.now() - current.started);
    current.heading.textContent = `第 ${current.number} 轮 · ${{ done: "已返回", failed: "未完成", stopped: "已停止" }[result]} · ${chatElapsed(duration)}`;
    if (final) current.body.textContent = "本轮为最终答复，完整内容见下方。";
    else if (current.text) renderChatReply(current.body, current.text);
    else current.body.textContent = "本轮未返回公开文字。";
    if (activeTool) setToolState(activeTool, result === "done" ? "returned" : result);
    activeTool = null;
  }

  function restorePlaceholder(number, loader) {
    restored = true;
    beginRound(number);
    current.heading.textContent = `第 ${number} 轮 · 点击查看`;
    current.body.textContent = "加载中…";
    const target = current;
    target.round.dataset.restored = "true";
    let loaded = false;
    target.round.addEventListener("toggle", async () => {
      if (!target.round.open || loaded) return;
      loaded = true;
      try {
        const data = await loader();
        if (data.final) target.body.textContent = "本轮为最终答复，完整内容见下方。";
        else if (data.text) renderChatReply(target.body, data.text);
        else target.body.textContent = "本轮未返回公开文字。";
        for (const tool of data.tools || []) {
          const row = document.createElement("li");
          const mark = document.createElement("span");
          const label = document.createElement("span");
          const time = document.createElement("span");
          mark.className = "chat-trace-mark";
          time.className = "chat-trace-time";
          time.textContent = chatElapsed(tool.duration_ms || 0);
          label.textContent = tool.label;
          row.append(mark, label, time);
          setToolState(row, tool.status);
          target.tools.append(row);
        }
        target.heading.textContent = `第 ${number} 轮 · 已返回 · ${chatElapsed(data.duration_ms || 0)}`;
      } catch (error) {
        target.body.textContent = `无法读取本轮：${error.message}。收起后可重试。`;
        loaded = false;
      }
    });
  }

  refresh();
  return {
    element: details,
    receive(type, text) {
      if (type === "round") {
        finishRound();
        beginRound(rounds + 1);
      } else if (type === "draft" && current) {
        current.text += text;
        renderChatReply(current.body, current.text, false);
      } else if (type === "draft_reset") {
        if (current) current.modelElapsed = performance.now() - current.started;
        finishRound();
      } else if (type === "delta" && current) {
        finishRound("done", true);
      } else if (type === "tool_start") {
        activeTool = addTool(text);
      } else if (["tool_done", "tool_failed", "tool_partial"].includes(type) && activeTool) {
        setToolState(activeTool, { tool_done: "returned", tool_failed: "failed", tool_partial: "partial" }[type]);
        activeTool.querySelector(".chat-trace-time").textContent = chatElapsed(performance.now() - Number(activeTool.dataset.started));
        activeTool = null;
      } else if (type === "tool_skipped") {
        addTool(text, "skipped");
      }
      refresh();
    },
    restorePlaceholder,
    finish(result) {
      window.clearInterval(timer);
      state = { done: "已完成", failed: "未完成", stopped: "已停止", interrupted: "已中断", running: "进行中" }[result] || result;
      if (result !== "done" && current?.round.dataset.restored !== "true") finishRound(result === "stopped" ? "stopped" : "failed");
      refresh();
    },
  };
}
