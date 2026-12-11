"use strict";

async function callAPI(path, method = "GET", payload) {
  const options = { method, cache: "no-store" };
  if (payload !== undefined) {
    options.headers = { "Content-Type": "application/json" };
    options.body = JSON.stringify(payload);
  }
  const response = await fetch(path, options);
  if (!response.ok) {
    throw new Error((await response.text()).trim() || `请求失败（HTTP ${response.status}）`);
  }
  return response.status === 204 ? null : response.json();
}

function setStatus(element, text, failed = false) {
  element.textContent = text;
  element.classList.toggle("error", failed);
}

async function confirmHostFingerprint(address, port) {
  const result = await callAPI("/api/servers/host-fingerprint", "POST", { address, port });
  return window.confirm(`服务器 ${address}:${port} 提供的 SSH 主机指纹：\n\n${result.host_fingerprint}\n\n请通过可信渠道核对该指纹。确认匹配并保存吗？`) ? result.host_fingerprint : "";
}

function confirmHelperDeployment(user, address, port) {
  return window.confirm(`将只读助手上传到 ${user} @ ${address}:${port} 的 ~/.veilbridge-helpers/，并运行校验。不会使用 sudo 或安装其他组件。确认部署吗？`);
}

function setupServers(form) {
  const addStatus = document.querySelector("#add-status");
  const addButton = form.querySelector("button");
  const authenticationInputs = [...form.querySelectorAll('input[name="auth_method"]')];
  const passwordField = document.querySelector("#password-field");
  const keyField = document.querySelector("#private-key-field");
  const passphraseField = document.querySelector("#passphrase-field");
  const passwordInput = passwordField.querySelector("input");
  const keyInput = keyField.querySelector("input");
  const passphraseInput = passphraseField.querySelector("input");
  for (const input of authenticationInputs) {
    input.addEventListener("change", () => {
      const useKey = input.value === "key" && input.checked;
      passwordField.hidden = useKey;
      keyField.hidden = !useKey;
      passphraseField.hidden = !useKey;
      passwordInput.required = !useKey;
      passwordInput.disabled = useKey;
      keyInput.required = useKey;
      keyInput.disabled = !useKey;
      passphraseInput.disabled = !useKey;
    });
  }
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const server = {
      name: fields.get("name"),
      address: fields.get("address"),
      user: fields.get("user"),
      port: Number(fields.get("port")),
      auth_method: fields.get("auth_method"),
      access_mode: fields.get("access_mode"),
      host_fingerprint: fields.get("host_fingerprint"),
    };
    const login = { password: fields.get("password"), passphrase: fields.get("passphrase") };
    const keyFile = keyInput.files[0];
    addButton.disabled = true;
    setStatus(addStatus, "正在保存…");
    try {
      if (!server.host_fingerprint.trim()) {
        setStatus(addStatus, "正在获取 SSH 主机指纹…");
        server.host_fingerprint = await confirmHostFingerprint(server.address, server.port);
        if (!server.host_fingerprint) {
          setStatus(addStatus, "已取消，服务器尚未保存。");
          addButton.disabled = false;
          return;
        }
      }
      if (server.auth_method === "key") {
        if (!keyFile) throw new Error("请选择 SSH 私钥文件。");
        if (keyFile.size > 24 * 1024) throw new Error("私钥文件不能超过 24 KiB。");
        login.private_key = await keyFile.text();
      }
      const saved = await callAPI("/api/servers", "POST", { server, ...login });
      login.password = "";
      login.private_key = "";
      login.passphrase = "";
      passwordInput.value = "";
      keyInput.value = "";
      passphraseInput.value = "";
      if (fields.has("deploy_helper") && confirmHelperDeployment(saved.user, saved.address, saved.port)) {
        setStatus(addStatus, "主机已保存，正在上传和测试只读助手…");
        try {
          await callAPI(`/api/servers/${saved.id}/helper`, "POST", {});
        } catch (error) {
          setStatus(addStatus, `服务器已保存，助手部署失败：${error.message}。请刷新后在服务器列表重试。`, true);
          return;
        }
      }
      window.location.reload();
    } catch (error) {
      setStatus(addStatus, error.message, true);
      addButton.disabled = false;
    }
  });

  const list = document.querySelector("#server-list");
  if (!list) return;
  const filter = document.querySelector("#server-filter");
  const accessFilter = document.querySelector("#access-filter");
  const noMatches = document.querySelector("#server-no-matches");
  const count = document.querySelector("#server-count");
  const status = document.querySelector("#server-status");
  function applyFilters() {
    const query = filter.value.trim().toLowerCase();
    let visible = 0;
    for (const row of list.children) {
      row.hidden = !row.dataset.search.toLowerCase().includes(query) ||
        (accessFilter.value !== "" && row.dataset.accessMode !== accessFilter.value);
      if (!row.hidden) visible++;
    }
    noMatches.hidden = visible > 0;
    count.textContent = visible === list.children.length ? `${visible} 台服务器` : `${visible} / ${list.children.length} 台服务器`;
  }
  filter.addEventListener("input", applyFilters);
  accessFilter.addEventListener("change", applyFilters);
  applyFilters();
  list.addEventListener("click", async (event) => {
    const button = event.target.closest("button[data-action]");
    if (!button) return;
    const row = button.closest("[data-server-id]");
    const name = row.querySelector(".server-name").textContent;
    const path = `/api/servers/${row.dataset.serverId}`;
    if (button.dataset.action === "helper") {
      if (!confirmHelperDeployment(row.dataset.user, row.dataset.address, row.dataset.port)) return;
      button.disabled = true;
      setStatus(status, `正在为 ${name} 部署并测试只读助手…`);
      try {
        await callAPI(`${path}/helper`, "POST", {});
        button.textContent = "更新只读助手";
        setStatus(status, `${name} 的只读助手已通过部署测试。`);
      } catch (error) {
        setStatus(status, `${name} · ${error.message}`, true);
      } finally {
        button.disabled = false;
      }
      return;
    }
    const remove = button.dataset.action === "delete";
    const updateCredentials = button.dataset.action === "credentials";
    const updateFingerprint = button.dataset.action === "fingerprint";
    const updatePermission = button.dataset.action === "permission";
    const nextMode = row.dataset.accessMode === "operations" ? "read_only" : "operations";
    if (remove && !window.confirm(`从 VeilBridge 移除「${name}」？`)) return;
    if (updatePermission && nextMode === "operations" && !window.confirm(`允许「${name}」通过 SSH 使用登录账户权限执行远程命令？执行前仍需确认。`)) return;
    const rowButtons = row.querySelectorAll("button");
    rowButtons.forEach((control) => { control.disabled = true; });
    setStatus(status, updatePermission ? `正在更新 ${name} 的权限…` : remove ? `正在移除 ${name}…` : updateCredentials ? `正在更新 ${name} 的登录凭据…` : updateFingerprint ? `正在设置 ${name} 的 SSH 主机指纹…` : `正在测试 ${name} 的 SSH…`);
    try {
      if (remove) {
        await callAPI(path, "DELETE", {});
        window.location.reload();
      } else if (updatePermission) {
        await callAPI(`${path}/permission`, "POST", { access_mode: nextMode });
        window.location.reload();
      } else if (updateCredentials || updateFingerprint) {
        const useKey = row.dataset.authMethod === "key";
        const dialog = document.querySelector("#credentials-dialog");
        const credentialForm = document.querySelector("#credentials-form");
        const title = document.querySelector("#credentials-title");
        const tip = document.querySelector("#credentials-status");
        const submit = credentialForm.querySelector('button[type="submit"]');
        const cancel = document.querySelector("#credentials-cancel");
        const fetchFingerprint = document.querySelector("#fetch-fingerprint");
        credentialForm.reset();
        fetchFingerprint.hidden = !updateFingerprint;
        fetchFingerprint.onclick = async () => {
          fetchFingerprint.disabled = true;
          try {
            const fingerprint = await confirmHostFingerprint(row.dataset.address, Number(row.dataset.port));
            if (fingerprint) credentialForm.elements.host_fingerprint.value = fingerprint;
          } catch (error) {
            setStatus(tip, error.message, true);
          } finally {
            fetchFingerprint.disabled = false;
          }
        };
        title.textContent = updateFingerprint ? "设置 SSH 主机指纹" : "填写 SSH 凭据";
        submit.textContent = updateFingerprint ? "保存指纹" : "保存凭据";
        setStatus(tip, updateFingerprint ? "请粘贴在可信服务器控制台核对过的 SHA256 指纹。" : "");
        let saved = false;
        const fieldGroup = updateFingerprint ? "fingerprint" : useKey ? "key" : "password";
        for (const field of credentialForm.querySelectorAll("[data-credential]")) {
          const active = field.dataset.credential === fieldGroup;
          const input = field.querySelector("input");
          field.hidden = !active;
          input.disabled = !active;
          input.required = active && input.name !== "passphrase";
        }
        await new Promise((resolve) => {
          dialog.addEventListener("close", () => {
            credentialForm.reset();
            credentialForm.onsubmit = null;
            cancel.onclick = null;
            dialog.oncancel = null;
            resolve();
          }, { once: true });
          cancel.onclick = () => dialog.close();
          dialog.oncancel = (cancelEvent) => {
            if (submit.disabled) cancelEvent.preventDefault();
          };
          credentialForm.onsubmit = async (submitEvent) => {
            submitEvent.preventDefault();
            submit.disabled = true;
            cancel.disabled = true;
            const fields = new FormData(credentialForm);
            try {
              if (updateFingerprint) {
                await callAPI(`${path}/fingerprint`, "POST", { host_fingerprint: fields.get("host_fingerprint") });
              } else if (useKey) {
                const selected = fields.get("private_key_file");
                if (!selected?.size || selected.size > 24 * 1024) throw new Error("请选择不超过 24 KiB 的 SSH 私钥文件。");
                await callAPI(`${path}/credentials`, "POST", { private_key: await selected.text(), passphrase: fields.get("passphrase") });
              } else {
                await callAPI(`${path}/credentials`, "POST", { password: fields.get("password") });
              }
              saved = true;
              dialog.close();
            } catch (error) {
              setStatus(tip, error.message, true);
            } finally {
              submit.disabled = false;
              cancel.disabled = false;
            }
          };
          dialog.showModal();
        });
        const fieldName = updateFingerprint ? "主机指纹" : "登录凭据";
        setStatus(status, saved ? `${name} 的${fieldName}已保存。` : "");
      } else {
        await callAPI(`${path}/test`, "POST", {});
        setStatus(status, `${name} 的 SSH 已连接。`);
      }
    } catch (error) {
      setStatus(status, `${name} · ${error.message}`, true);
    } finally {
      rowButtons.forEach((control) => { control.disabled = false; });
    }
  });
}

async function readEventStream(path, payload, signal, onEvent) {
  const response = await fetch(path, {
    method: "POST",
    cache: "no-store",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    signal,
  });
  if (!response.ok) throw new Error((await response.text()).trim() || `请求失败（HTTP ${response.status}）`);
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let pending = "";
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      const lines = (pending + decoder.decode(value, { stream: true })).split("\n");
      pending = lines.pop();
      for (const line of lines) {
        if (!line.trim()) continue;
        const event = JSON.parse(line);
        if (event.type === "done") return event;
        if (event.type === "error") throw new Error(event.text);
        onEvent(event);
      }
    }
    throw new Error("连接在完成前中断，结果未确认。");
  } finally {
    await reader.cancel().catch(() => {});
  }
}

function setupSandboxSettings(list) {
  const dialog = document.querySelector("#sandbox-dialog");
  const form = document.querySelector("#sandbox-form");
  const status = document.querySelector("#sandbox-status");
  const disable = document.querySelector("#sandbox-disable");
  const cancel = document.querySelector("#sandbox-cancel");
  const buttons = [...form.querySelectorAll("button")];
  const serverStatus = document.querySelector("#server-status");
  let serverPath = "";
  list.addEventListener("click", async (event) => {
    const button = event.target.closest("button[data-sandbox]");
    if (!button) return;
    const row = button.closest("[data-server-id]");
    const path = `/api/servers/${row.dataset.serverId}`;
    if (button.dataset.sandbox === "test") {
      button.disabled = true;
      setStatus(serverStatus, "正在测试沙箱…");
      try {
        await callAPI(`${path}/sandbox-test`, "POST", {});
        setStatus(serverStatus, "沙箱已返回有效的发行版报告；测试未调用模型。");
      } catch (error) { setStatus(serverStatus, error.message, true); }
      finally { button.disabled = false; }
      return;
    }
    serverPath = path;
    form.reset();
    disable.hidden = !row.querySelector('[data-sandbox="test"]');
    setStatus(status, "");
    dialog.showModal();
  });
  async function save(payload) {
    buttons.forEach((button) => { button.disabled = true; });
    try {
      await callAPI(`${serverPath}/sandbox`, "POST", await payload());
      dialog.close();
      window.location.reload();
    } catch (error) { setStatus(status, error.message, true); }
    finally { buttons.forEach((button) => { button.disabled = false; }); }
  }
  dialog.addEventListener("cancel", (event) => { if (cancel.disabled) event.preventDefault(); });
  dialog.addEventListener("close", () => form.reset());
  cancel.addEventListener("click", () => dialog.close());
  disable.addEventListener("click", () => save(() => ({ disable: true })));
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    save(async () => {
      const key = fields.get("private_key_file");
      if (!key?.size || key.size > 24 * 1024) throw new Error("请选择不超过 24 KiB 的 SSH 私钥文件。");
      return { user: fields.get("user"), private_key: await key.text(), passphrase: fields.get("passphrase") };
    });
  });
}

function setupModelSettings(modelForm) {
  const gateway = document.querySelector("#gateway");
  const models = document.querySelector("#models");
  const loadModels = document.querySelector("#load-models");
  const saveModel = document.querySelector("#save-model");
  const modelStatus = document.querySelector("#model-status");
  const modelIndicator = document.querySelector("#model-indicator");
  let savedGateway = modelForm.dataset.savedGateway;
  let savedModel = modelForm.dataset.savedModel;
  let discoveredGateway = "";
  let busy = false;

  function updateControls() {
    const hasModels = discoveredGateway !== "" && discoveredGateway === gateway.value.trim();
    gateway.disabled = busy;
    loadModels.disabled = busy;
    models.disabled = busy || !hasModels;
    saveModel.disabled = busy || !hasModels || !models.value;
  }

  gateway.addEventListener("input", () => {
    updateControls();
    setStatus(modelStatus, gateway.value.trim() === savedGateway && savedModel ? `当前使用 ${savedModel}` : "读取模型列表后保存设置。");
  });
  models.addEventListener("change", () => {
    updateControls();
    setStatus(modelStatus, models.value === savedModel && gateway.value.trim() === savedGateway ? `当前使用 ${savedModel}` : "请保存所选模型。");
  });

  loadModels.addEventListener("click", async () => {
    if (!gateway.reportValidity()) return;
    const candidate = gateway.value.trim();
    const previous = models.value;
    busy = true;
    updateControls();
    setStatus(modelStatus, "正在读取模型列表…");
    try {
      const available = await callAPI(`/api/model/models?${new URLSearchParams({ gateway: candidate })}`);
      models.replaceChildren(...available.map((model) => new Option(model.id, model.id)));
      const retained = candidate === savedGateway && available.find((model) => model.id === (previous || savedModel));
      const preferred = available.find((model) => /deepseek/i.test(model.id));
      models.value = (retained || preferred || available[0]).id;
      discoveredGateway = candidate;
      setStatus(modelStatus, models.value === savedModel && candidate === savedGateway ? `当前使用 ${savedModel}` : "请选择模型并保存。");
    } catch (error) {
      discoveredGateway = "";
      setStatus(modelStatus, error.message, true);
    } finally {
      busy = false;
      updateControls();
    }
  });

  modelForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const selected = { gateway: gateway.value.trim(), model: models.value };
    busy = true;
    updateControls();
    setStatus(modelStatus, "正在保存模型设置…");
    try {
      const saved = await callAPI("/api/model", "POST", selected);
      savedModel = saved.model;
      savedGateway = saved.gateway;
      discoveredGateway = saved.gateway;
      gateway.value = saved.gateway;
      modelIndicator.textContent = "已配置";
      setStatus(modelStatus, `已保存，当前使用 ${savedModel}。`);
    } catch (error) {
      setStatus(modelStatus, error.message, true);
    } finally {
      busy = false;
      updateControls();
    }
  });

  updateControls();
}

function setupChat(page) {
  const questionForm = document.querySelector("#question-form");
  const question = document.querySelector("#question");
  const agentMode = document.querySelector("#agent-mode");
  const saveEvidence = document.querySelector("#save-evidence");
  const sendChat = document.querySelector("#send-chat");
  const stopChat = document.querySelector("#stop-chat");
  const chatStatus = document.querySelector("#chat-status");
  const answers = document.querySelector("#answers");
  const prepareAction = document.querySelector("#prepare-operation");
  const execCommandInput = document.querySelector("#exec-command");
  const execStatus = document.querySelector("#exec-status");
  const execOutput = document.querySelector("#exec-output");
  const clearOutput = document.querySelector("#clear-output");
  const execProgress = document.querySelector("#exec-progress");
  const confirmation = document.querySelector("#operation-confirmation");
  const operationDescription = document.querySelector("#operation-description");
  const operationCommand = document.querySelector("#operation-command");
  const confirmAction = document.querySelector("#operation-confirm");
  const cancelAction = document.querySelector("#operation-cancel");
  const extractCommands = document.querySelector("#extract-commands");
  const extractOptions = document.querySelector("#extract-options");
  const extractGroup = document.querySelector("#extract-group");
  const extractApply = document.querySelector("#extract-apply");
  const sessionSelect = document.querySelector("#session-select");
  const sessionNew = document.querySelector("#session-new");
  const sessionDelete = document.querySelector("#session-delete");
  const evidenceDelete = document.querySelector("#evidence-delete");
  const canOperate = Boolean(prepareAction && execCommandInput);
  let activeChat = null;
  let operating = false;
  let pendingOperation = null;
  let session = null;
  let sessionsBusy = false;
  let lastCompletedReply = null;
  let extractingCommands = false;
  let extractedGroups = [];
  answers.addEventListener("click", copyChatCode);
  answers.addEventListener("click", loadChatImage);

  function updateControls() {
    sendChat.disabled = Boolean(activeChat) || sessionsBusy || !session || operating || Boolean(pendingOperation) || !question.value.trim();
    stopChat.hidden = !activeChat;
    sessionSelect.disabled = sessionsBusy || Boolean(activeChat) || operating || Boolean(pendingOperation) || extractingCommands;
    sessionNew.disabled = sessionSelect.disabled;
    sessionDelete.disabled = sessionSelect.disabled || !session;
    evidenceDelete.disabled = sessionSelect.disabled || !session;
    if (saveEvidence) saveEvidence.disabled = Boolean(activeChat) || !agentMode.checked;
    if (canOperate) {
      prepareAction.disabled = operating || Boolean(pendingOperation) || extractingCommands || !execCommandInput.value.trim();
      execCommandInput.disabled = operating || Boolean(pendingOperation) || extractingCommands;
      extractCommands.disabled = operating || Boolean(pendingOperation) || Boolean(activeChat) || extractingCommands || !lastCompletedReply;
      extractCommands.title = lastCompletedReply ? "从本会话最新已保存的最终答复提取" : "当前提问尚无已保存的最终答复";
      if (extractApply) extractApply.disabled = operating || Boolean(pendingOperation) || Boolean(activeChat) || extractingCommands || !extractedGroups.length;
    }
    if (confirmation) confirmation.hidden = !pendingOperation;
  }

  async function refreshSessions(selectedID) {
    const list = await callAPI(`/api/chat/conversations?${new URLSearchParams({ server_id: page.dataset.serverId })}`);
    sessionSelect.replaceChildren(...list.map((item) => {
      const option = document.createElement("option");
      option.value = item.id;
      option.textContent = item.title;
      return option;
    }));
    if (selectedID) sessionSelect.value = selectedID;
    if (!sessionSelect.value && list.length) sessionSelect.value = list[0].id;
  }

  function clearExtractOptions() {
    extractedGroups = [];
    if (extractOptions) extractOptions.hidden = true;
    extractGroup?.replaceChildren();
  }

  async function restoreTrace(run, target) {
    const query = { server_id: page.dataset.serverId, session_id: run.session_id, run_id: run.id };
    try {
      const numbers = await callAPI(`/api/chat/rounds?${new URLSearchParams(query)}`);
      for (const number of numbers) target.restorePlaceholder(number, () => callAPI(`/api/chat/rounds?${new URLSearchParams({ ...query, round: number })}`));
      target.finish({ completed: "done", failed: "failed", stopped: "stopped", interrupted: "interrupted", running: "running" }[run.status] || "failed");
    } catch (error) {
      target.finish("failed");
      setStatus(chatStatus, `无法恢复诊断轮次：${error.message}`, true);
    }
  }

  function renderSession() {
    answers.replaceChildren();
    lastCompletedReply = null;
    clearExtractOptions();
    const url = new URL(window.location.href);
    if (session) url.searchParams.set("session", session.id);
    else url.searchParams.delete("session");
    window.history.replaceState(window.history.state, "", url);
    if (!session) return;
    const runs = session.runs || [];
    const appendTrace = (article, run) => {
      const trace = createChatTrace();
      article.append(trace.element);
      restoreTrace(run, trace);
    };
    const appendIncomplete = (run) => {
      const article = document.createElement("article");
      const prompt = document.createElement("p");
      const incomplete = document.createElement("p");
      prompt.className = "message-text chat-user";
      prompt.textContent = run.question;
      incomplete.className = "chat-run-incomplete";
      incomplete.textContent = "本次回答未完成，已保存的诊断轮次可展开查看。";
      article.append(prompt);
      appendTrace(article, run);
      article.append(incomplete);
      answers.append(article);
    };
    for (let index = 0; index + 1 < session.messages.length; index += 2) {
      for (const interrupted of runs.filter((entry) => entry.status !== "completed" && entry.base_revision === index / 2)) appendIncomplete(interrupted);
      const article = document.createElement("article");
      const prompt = document.createElement("p");
      const answer = document.createElement("div");
      prompt.className = "message-text chat-user";
      prompt.textContent = session.messages[index].content;
      answer.className = "chat-reply";
      const reply = session.messages[index + 1].content;
      renderChatReply(answer, reply);
      article.append(prompt);
      const replyID = index / 2 + 1;
      const run = runs.find((entry) => entry.status === "completed" && entry.reply_id === replyID);
      if (run) appendTrace(article, run);
      article.append(answer);
      answers.append(article);
      lastCompletedReply = { sessionID: session.id, revision: session.revision, replyID };
    }
    for (const run of runs.filter((entry) => entry.status !== "completed" && entry.base_revision >= session.revision)) {
      appendIncomplete(run);
      lastCompletedReply = null;
    }
    answers.scrollTop = answers.scrollHeight;
  }

  async function loadSession(id) {
    const loaded = await callAPI(`/api/chat/conversations?${new URLSearchParams({ server_id: page.dataset.serverId, id })}`);
    session = loaded;
    sessionSelect.value = id;
    renderSession();
  }

  async function createSession() {
    session = await callAPI("/api/chat/conversations", "POST", { server_id: page.dataset.serverId, action: "create" });
    const option = new Option(session.title, session.id, false, true);
    sessionSelect.prepend(option);
    sessionSelect.value = session.id;
    renderSession();
  }

  async function changeSession(action) {
    sessionsBusy = true;
    updateControls();
    try {
      if (action === "create") await createSession();
      else if (action === "delete") {
        if (!session || !window.confirm(`删除会话「${session.title}」及其聊天记录？`)) return;
        await callAPI("/api/chat/conversations", "POST", { server_id: page.dataset.serverId, id: session.id, revision: session.revision, action: "delete" });
        session = null;
        renderSession();
        await refreshSessions();
        if (sessionSelect.value) await loadSession(sessionSelect.value);
        else await createSession();
      } else await loadSession(sessionSelect.value);
      setStatus(chatStatus, "");
    } catch (error) {
      if (session) sessionSelect.value = session.id;
      setStatus(chatStatus, error.message, true);
    } finally {
      sessionsBusy = false;
      updateControls();
    }
  }

  sessionNew.addEventListener("click", () => changeSession("create"));
  evidenceDelete.addEventListener("click", async () => {
    if (!session || !window.confirm("删除当前会话保存的认证日志副本？聊天记录和远程日志不会删除。")) return;
    sessionsBusy = true;
    updateControls();
    try {
      await callAPI("/api/chat/evidence/delete", "POST", { server_id: page.dataset.serverId, session_id: session.id });
      setStatus(chatStatus, "当前会话的加密证据副本已删除。");
    } catch (error) {
      setStatus(chatStatus, error.message, true);
    } finally {
      sessionsBusy = false;
      updateControls();
    }
  });
  agentMode.addEventListener("change", updateControls);
  sessionDelete.addEventListener("click", () => changeSession("delete"));
  sessionSelect.addEventListener("change", () => changeSession("load"));
  sessionsBusy = true;
  refreshSessions(new URLSearchParams(window.location.search).get("session")).then(async () => {
    if (sessionSelect.value) await loadSession(sessionSelect.value);
    else await createSession();
  }).catch((error) => setStatus(chatStatus, error.message, true)).finally(() => { sessionsBusy = false; updateControls(); });

  async function previewOperation(command) {
    if (!canOperate || operating || pendingOperation || extractingCommands) return;
    if (!command) {
      setStatus(execStatus, "请输入要执行的远程命令。", true);
      return;
    }
    operating = true;
    updateControls();
    try {
      setStatus(execStatus, "正在准备操作预览…");
      const operation = await callAPI("/api/servers/operation/prepare", "POST", { server_id: page.dataset.serverId, command });
      const description = `${operation.server_name} (${operation.user}@${operation.address}:${operation.port}) · 使用 SSH 登录账户权限`;
      pendingOperation = { id: operation.operation_id, description, command: operation.command };
      operationDescription.textContent = description;
      operationCommand.textContent = `远端命令：\n${operation.command}`;
      setStatus(execStatus, "");
    } catch (error) {
      setStatus(execStatus, error.message, true);
    } finally {
      operating = false;
      updateControls();
      if (pendingOperation) confirmAction.focus();
    }
  }

  confirmAction?.addEventListener("click", async () => {
    if (!pendingOperation || operating) return;
    const { id, description, command } = pendingOperation;
    pendingOperation = null;
    operating = true;
    updateControls();
    execOutput.textContent = "";
    if (execProgress) execProgress.textContent = "";
    const banner = document.createElement("div");
    banner.className = "exec-banner";
    banner.textContent = `${description}\n${command.includes("\n") ? "等待第一步开始…" : `$ ${command}`}\n`;
    execOutput.append(banner);
    const decoders = { stdout: new TextDecoder(), stderr: new TextDecoder() };
    function appendOutput(kind, text) {
      if (!text) return;
      const atBottom = execOutput.scrollHeight - execOutput.scrollTop - execOutput.clientHeight < 48;
      const chunk = document.createElement("span");
      chunk.className = `operation-${kind}`;
      chunk.textContent = text;
      execOutput.append(chunk);
      if (atBottom) execOutput.scrollTop = execOutput.scrollHeight;
    }
    try {
      setStatus(execStatus, "正在执行已确认的操作…");
      await readEventStream("/api/servers/operation/execute", { operation_id: id }, undefined, (event) => {
        const { type, data, text, current, total, stmt, step, code } = event;
        if (type === "stdout" || type === "stderr") {
          const bytes = Uint8Array.from(atob(data), (character) => character.charCodeAt(0));
          appendOutput(type, decoders[type].decode(bytes, { stream: true }));
        } else if (type === "status") {
          setStatus(execStatus, text);
        } else if (type === "exec-step") {
          if (execProgress) execProgress.textContent = `▶ 第 ${current}/${total} 步`;
          appendOutput("exec-step", `\n──── 第 ${current}/${total} 步 ────\n${stmt || ""}\n`);
          setStatus(execStatus, `正在执行第 ${current}/${total} 步…`);
        } else if (type === "exec-fail") {
          if (execProgress) execProgress.textContent = `✗ 第 ${step} 步失败`;
          appendOutput("exec-fail", `\n✗ 第 ${step} 步失败（退出码 ${code ?? "未知"}），已停止后续命令。\n`);
          setStatus(execStatus, `第 ${step} 步执行失败。`, true);
        } else if (type === "notice") {
          appendOutput(type, `\n${text}\n`);
        }
      });
      setStatus(execStatus, "命令执行成功。");
    } catch (error) {
      setStatus(execStatus, error.message, true);
    } finally {
      for (const [kind, decoder] of Object.entries(decoders)) appendOutput(kind, decoder.decode());
      operating = false;
      updateControls();
      execCommandInput.focus();
    }
  });

  cancelAction?.addEventListener("click", () => {
    pendingOperation = null;
    setStatus(execStatus, "已取消操作。");
    updateControls();
    execCommandInput.focus();
  });

  function prepareSelectedOperation() {
    return previewOperation(execCommandInput.value);
  }
  extractCommands?.addEventListener("click", async () => {
    if (extractCommands.disabled) return;
    const source = lastCompletedReply;
    extractingCommands = true;
    clearExtractOptions();
    updateControls();
    extractCommands.textContent = "正在提取…";
    setStatus(execStatus, "正在让模型整理回复中的可执行命令…");
    try {
      const result = await callAPI("/api/chat/commands", "POST", { server_id: page.dataset.serverId, session_id: source.sessionID, revision: source.revision, reply_id: source.replyID });
      if (!result.groups.length) {
        setStatus(execStatus, "最近的 AI 回复中没有可执行命令。", true);
        return;
      }
      extractedGroups = result.groups;
      if (result.groups.length === 1) applyExtractedGroup(0);
      else {
        extractGroup.replaceChildren(...result.groups.map((group, index) => new Option(group.label, String(index))));
        extractOptions.hidden = false;
        setStatus(execStatus, "最终答复包含多个候选方案，请选择后填入；不会自动执行。");
      }
    } catch (error) {
      setStatus(execStatus, error.message, true);
    } finally {
      extractingCommands = false;
      extractCommands.textContent = "从 AI 回复提取命令";
      updateControls();
    }
  });
  function applyExtractedGroup(index) {
    const group = extractedGroups[index];
    if (!group) return;
    if (execCommandInput.value.trim() && execCommandInput.value !== group.script && !window.confirm("执行框已有命令，是否替换为所选方案？")) return;
    execCommandInput.value = group.script;
    setStatus(execStatus, `已从最终答复提取「${group.label}」，请预览并确认。`);
    updateControls();
  }
  extractApply?.addEventListener("click", () => applyExtractedGroup(Number(extractGroup.value)));
  prepareAction?.addEventListener("click", prepareSelectedOperation);
  clearOutput?.addEventListener("click", () => {
    execOutput.textContent = "";
  });
  execCommandInput?.addEventListener("input", updateControls);
  execCommandInput?.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" || !event.ctrlKey || event.isComposing || event.keyCode === 229) return;
    event.preventDefault();
    if (!prepareAction.disabled) prepareSelectedOperation();
  });

  question.addEventListener("input", updateControls);
  question.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" || event.shiftKey || event.isComposing || event.keyCode === 229) return;
    event.preventDefault();
    if (!sendChat.disabled) questionForm.requestSubmit();
  });
  stopChat.addEventListener("click", () => activeChat?.abort());

  questionForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (sendChat.disabled) return;
    const text = question.value.trim();
    const requestedCommand = text.match(/^\/(?:exec|run)\s+(.+)$/s);
    if (requestedCommand) {
      if (!canOperate) {
        setStatus(chatStatus, "这台服务器是只读操作。可在服务器列表切换为执行操作。", true);
        return;
      }
      if (extractingCommands) {
        setStatus(chatStatus, "请等待命令提取完成后再预览。", true);
        return;
      }
      execCommandInput.value = requestedCommand[1].trim();
      question.value = "";
      updateControls();
      await previewOperation(execCommandInput.value);
      return;
    }
    if (!text || [...text].length > 4000) {
      setStatus(chatStatus, "请输入 1–4000 字的分析问题。", true);
      return;
    }
    if (!session || sessionsBusy) return;
    const article = document.createElement("article");
    const prompt = document.createElement("p");
    const answer = document.createElement("div");
    prompt.textContent = text;
    prompt.className = "message-text chat-user";
    prompt.setAttribute("aria-label", "你的消息");
    answer.className = "chat-reply";
    answer.setAttribute("aria-label", "助手回复");
    const useAgent = agentMode.checked;
    const trace = useAgent ? createChatTrace() : null;
    article.append(prompt);
    if (trace) article.append(trace.element);
    article.append(answer);
    answers.append(article);
    answers.scrollTop = answers.scrollHeight;
    activeChat = new AbortController();
    lastCompletedReply = null;
    clearExtractOptions();
    question.value = "";
    updateControls();
    setStatus(chatStatus, "正在准备会话上下文…");
    let draft = "";
    let reply = "";
    let thinkingOpen = false;
    let frame = 0;
    function paintReply(state) {
      if (frame) window.cancelAnimationFrame(frame);
      frame = 0;
      const atBottom = answers.scrollHeight - answers.scrollTop - answers.clientHeight < 48;
      answer.dataset.state = state;
      renderChatReply(answer, reply || draft, state === "complete");
      if (atBottom) answers.scrollTop = answers.scrollHeight;
    }
    try {
      const payload = { server_id: page.dataset.serverId, session_id: session.id, revision: session.revision, question: text, scope: "auto", agent: useAgent, save_evidence: useAgent && Boolean(saveEvidence?.checked) };
      if (saveEvidence) saveEvidence.checked = false;
      let evidenceNotice = "";
      const saved = await readEventStream("/api/chat/live", payload, activeChat.signal, ({ type, text }) => {
        if (type === "status") setStatus(chatStatus, text);
        if (type === "notice") evidenceNotice = text;
        if (type === "round") setStatus(chatStatus, "正在通过 Magpie 分析…");
        if (type === "tool_start") setStatus(chatStatus, `${text}…`);
        trace?.receive(type, text);
        if (type === "draft_reset") {
          draft = "";
          paintReply("streaming");
        } else if (type === "thinking") {
          if (text === "…" && thinkingOpen) {
            thinkingOpen = false;
            return;
          }
          thinkingOpen = true;
        } else if (type === "draft" || type === "delta") {
          if (!reply && !draft) setStatus(chatStatus, "正在接收回答…");
          if (type === "draft") draft += text;
          else {
            draft = "";
            reply += text;
          }
          if (!frame) frame = window.requestAnimationFrame(() => paintReply("streaming"));
        }
      });
      paintReply("complete");
      trace?.finish("done");
      session.revision = saved.revision;
      lastCompletedReply = { sessionID: session.id, revision: saved.revision, replyID: saved.reply_id };
      session.title = saved.title;
      const selected = sessionSelect.selectedOptions[0];
      selected.textContent = session.title;
      sessionSelect.prepend(selected);
      sessionSelect.value = session.id;
      setStatus(chatStatus, evidenceNotice || "回答已完成。");
    } catch (error) {
      const stopped = activeChat.signal.aborted;
      draft = "";
      paintReply("incomplete");
      trace?.finish(stopped ? "stopped" : "failed");
      if (!answer.textContent && !trace) article.remove();
      if (!stopped && !question.value) question.value = text;
      setStatus(chatStatus, stopped ? "已停止生成；可刷新确认会话记录。" : `${error.message}${answer.textContent ? " 当前回答未确认保存，可刷新会话或复制保留。" : ""}`, !stopped);
    } finally {
      activeChat = null;
      updateControls();
      question.focus();
    }
  });
  updateControls();
}

const serverForm = document.querySelector("#server-form");
if (serverForm) setupServers(serverForm);
const serverList = document.querySelector("#server-list");
if (serverList && document.querySelector("#sandbox-dialog")) setupSandboxSettings(serverList);
const modelForm = document.querySelector("#model-form");
if (modelForm) setupModelSettings(modelForm);
const blacklistForm = document.querySelector("#blacklist-form");
if (blacklistForm) {
  const commands = document.querySelector("#blacklist-commands");
  const status = document.querySelector("#blacklist-status");
  const submit = blacklistForm.querySelector('button[type="submit"]');
  submit.disabled = true;
  callAPI("/api/command-blacklist").then((rules) => {
    document.querySelector("#blacklist-builtins").textContent = `内置命令：${rules.builtins.join("、")}；另有清空文件和危险子命令规则。`;
    commands.value = (rules.commands || []).join("\n");
    submit.disabled = false;
  }).catch((error) => setStatus(status, error.message, true));
  blacklistForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    submit.disabled = true;
    try {
      const rules = await callAPI("/api/command-blacklist", "POST", { commands: commands.value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean) });
      commands.value = rules.commands.join("\n");
      setStatus(status, "已保存；此前的操作预览需要重新确认。");
    } catch (error) { setStatus(status, error.message, true); }
    finally { submit.disabled = false; }
  });
}
const chatPage = document.querySelector("#chat-page");
if (chatPage) setupChat(chatPage);
