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
  let active;
  let thinking;
  let rounds = 0;
  let queries = 0;
  const notes = new Set();
  let state = "进行中";

  function refresh() {
    const now = performance.now();
    const label = `${state} · ${rounds} 轮 · ${queries} 次查询 · ${chatElapsed(now - started)}`;
    if (summary.textContent !== label) summary.textContent = label;
    if (active) active.time.textContent = chatElapsed(now - active.started);
  }

  function finishStep(result) {
    if (!active) return;
    active.row.dataset.state = result;
    active.mark.textContent = { done: "已返回", failed: "失败", stopped: "已停止" }[result];
    active.time.textContent = chatElapsed(performance.now() - active.started);
    active = null;
  }

  function appendStep(text, type = "running") {
    const follow = steps.scrollHeight - steps.scrollTop - steps.clientHeight < 24;
    const row = document.createElement("li");
    const mark = document.createElement("span");
    const label = document.createElement("span");
    const time = document.createElement("span");
    row.dataset.state = type;
    mark.className = "chat-trace-mark";
    mark.textContent = type === "skipped" ? "未执行" : "进行中";
    label.textContent = text;
    time.className = "chat-trace-time";
    row.append(mark, label, time);
    steps.append(row);
    if (follow) steps.scrollTop = steps.scrollHeight;
    if (type === "running") active = { row, mark, label, time, started: performance.now() };
  }

  refresh();
  const timer = window.setInterval(refresh, 1000);
  return {
    element: details,
    receive(type, text) {
      if (type === "thinking") {
        if (text === "…" && thinking) {
          thinking.open = false;
          thinking = null;
          return;
        }
        if (!thinking) {
          const heading = document.createElement("summary");
          heading.textContent = "思考过程";
          thinking = document.createElement("details");
          thinking.className = "chat-thinking";
          thinking.append(heading);
          steps.after(thinking);
        }
        const chunk = document.createElement("p");
        chunk.textContent = text;
        thinking.append(chunk);
        return;
      }
      if (type === "draft_reset" && active && text && !notes.has(text)) {
        const note = document.createElement("details");
        const heading = document.createElement("summary");
        const content = document.createElement("p");
        note.className = "chat-trace-note";
        heading.textContent = "进展摘要";
        content.textContent = text;
        note.append(heading, content);
        steps.append(note);
        notes.add(text);
      } else if (type === "round" || type === "tool_start") {
        finishStep("done");
        if (type === "round") rounds++;
        else queries++;
        appendStep(text);
      } else if (type === "tool_done" || type === "tool_failed") {
        finishStep(type === "tool_done" ? "done" : "failed");
      } else if (type === "tool_skipped") {
        finishStep("done");
        appendStep(text, "skipped");
      } else {
        return;
      }
      refresh();
    },
    finish(result) {
      window.clearInterval(timer);
      if (thinking) thinking.open = false;
      state = { done: "已完成", failed: "未完成", stopped: "已停止" }[result];
      finishStep(result);
      refresh();
    },
  };
}
