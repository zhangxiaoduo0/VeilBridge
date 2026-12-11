package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type pendingPreview struct {
	serverID string
	question string
	model    modelConfig
	summary  logSummary
	created  time.Time
}

type pendingOperation struct {
	serverID    string
	address     string
	port        int
	user        string
	fingerprint string
	revision    uint64
	operation   serverOperation
	created     time.Time
}

type operationStore struct {
	mu      sync.Mutex
	entries map[string]pendingOperation
}

func (store *operationStore) put(operation pendingOperation) (string, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	for identifier, current := range store.entries {
		if time.Since(current.created) >= 5*time.Minute {
			delete(store.entries, identifier)
		}
	}
	if len(store.entries) >= 128 {
		return "", errors.New("操作确认数量已达上限")
	}
	id, err := randomID()
	if err != nil {
		return "", err
	}
	operation.created = time.Now()
	store.entries[id] = operation
	return id, nil
}

func (store *operationStore) take(id string) (pendingOperation, bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	operation, exists := store.entries[id]
	if exists {
		delete(store.entries, id)
	}
	return operation, exists && time.Since(operation.created) < 5*time.Minute
}

type previewStore struct {
	mu      sync.Mutex
	entries map[string]pendingPreview
}

func newPreviewStore() *previewStore {
	return &previewStore{entries: make(map[string]pendingPreview)}
}

func (store *previewStore) put(preview pendingPreview) (string, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.expireLocked(time.Now())
	if len(store.entries) >= 256 {
		return "", errors.New("pending preview limit reached")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	identifier := hex.EncodeToString(nonce[:])
	preview.created = time.Now()
	store.entries[identifier] = preview
	return identifier, nil
}

func (store *previewStore) take(identifier string) (pendingPreview, bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.expireLocked(time.Now())
	entry, exists := store.entries[identifier]
	if exists {
		delete(store.entries, identifier)
	}
	return entry, exists
}

func (store *previewStore) expireLocked(now time.Time) {
	for identifier, entry := range store.entries {
		if now.Sub(entry.created) > 5*time.Minute {
			delete(store.entries, identifier)
		}
	}
}

func localApplicationHandler(auditPath, configPath string) http.Handler {
	return localApplicationHandlerWithShutdown(auditPath, configPath, nil)
}

func localApplicationHandlerWithShutdown(auditPath, configPath string, cancel context.CancelFunc) http.Handler {
	store := &configStore{path: configPath}
	if err := store.migrate(); err != nil {
		log.Printf("无法读取本地配置 %q：%v", configPath, err)
		mux := http.NewServeMux()
		registerLocalControlRoutes(mux, cancel, false)
		mux.HandleFunc("/", func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Cache-Control", "no-store")
			http.Error(writer, "本地配置不可用；请核对配置路径，并用原系统账户重新启动", http.StatusServiceUnavailable)
		})
		return mux
	}
	return applicationHandlerWithShutdown(auditPath, store, collectJournal, testSSH, cancel)
}

func registerLocalControlRoutes(mux *http.ServeMux, cancel context.CancelFunc, ready bool) {
	mux.HandleFunc("/api/health", func(writer http.ResponseWriter, request *http.Request) {
		if !validAPIRequest(writer, request, false) {
			return
		}
		if !ready {
			writeJSON(writer, http.StatusServiceUnavailable, map[string]string{"service": "veilbridge", "error": "config_unavailable"})
			return
		}
		writeJSON(writer, http.StatusOK, map[string]string{"service": "veilbridge"})
	})
	if cancel == nil {
		return
	}
	mux.HandleFunc("/api/shutdown", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writer.Header().Set("Allow", http.MethodPost)
			http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !validAPIRequest(writer, request, true) {
			return
		}
		writer.WriteHeader(http.StatusNoContent)
		cancel()
	})
}

func applicationHandler(auditPath, configPath string, collect func(context.Context, serverRecord) (logSummary, error), check func(context.Context, serverRecord) error) http.Handler {
	return applicationHandlerWithShutdown(auditPath, &configStore{path: configPath}, collect, check, nil)
}

func applicationHandlerWithShutdown(auditPath string, config *configStore, collect func(context.Context, serverRecord) (logSummary, error), check func(context.Context, serverRecord) error, cancel context.CancelFunc) http.Handler {
	pending := newPreviewStore()
	operations := &operationStore{entries: make(map[string]pendingOperation)}
	mux := http.NewServeMux()
	page := func(templateName string) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
			if !validPageRequest(writer, request) {
				return
			}
			if templateName == "servers.html" || templateName == "chat.html" {
				settings, err := config.load()
				if err != nil {
					http.Error(writer, "无法读取本地配置", http.StatusInternalServerError)
					return
				}
				if templateName == "servers.html" {
					writeLocalPage(writer, request, templateName, map[string]any{"Servers": settings.Servers, "Gateway": settings.Model.Gateway, "Model": settings.Model.Model, "ShowSandboxSettings": false, "HelperAvailable": helperAvailable()})
					return
				}
				selected, exists := settings.server(request.URL.Query().Get("server"))
				if !exists {
					http.NotFound(writer, request)
					return
				}
				writeLocalPage(writer, request, templateName, map[string]any{
					"Server": selected,
				})
				return
			}
		}
	}
	mux.HandleFunc("/", func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/" {
			http.NotFound(writer, request)
			return
		}
		page("servers.html")(writer, request)
	})
	mux.HandleFunc("/chat", page("chat.html"))
	mux.Handle("/status", dashboardHandler(auditPath))
	mux.HandleFunc("/console.css", serveLocalAsset("console.css", "text/css; charset=utf-8"))
	mux.HandleFunc("/dialogs.css", serveLocalAsset("dialogs.css", "text/css; charset=utf-8"))
	mux.HandleFunc("/app.js", serveLocalAsset("app.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("/chat-ui.js", serveLocalAsset("chat-ui.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("/assets/markdown-it.min.js", serveLocalAsset("web-assets/markdown-it.min.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("/assets/highlight.min.js", serveLocalAsset("web-assets/highlight.min.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("/assets/highlight.css", serveLocalAsset("web-assets/highlight.css", "text/css; charset=utf-8"))
	mux.HandleFunc("/assets/markdown-it-LICENSE.txt", serveLocalAsset("web-assets/markdown-it-LICENSE.txt", "text/plain; charset=utf-8"))
	mux.HandleFunc("/assets/highlight.js-LICENSE.txt", serveLocalAsset("web-assets/highlight.js-LICENSE.txt", "text/plain; charset=utf-8"))
	registerLocalControlRoutes(mux, cancel, true)
	mux.HandleFunc("/api/servers", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodGet {
			if !validAPIRequest(writer, request, false) {
				return
			}
			settings, err := config.load()
			if err != nil {
				http.Error(writer, "无法读取服务器配置", http.StatusInternalServerError)
				return
			}
			writeJSON(writer, http.StatusOK, settings.Servers)
			return
		}
		if request.Method != http.MethodPost || !validAPIRequest(writer, request, true) {
			if request.Method != http.MethodPost {
				writer.Header().Set("Allow", "GET, POST")
				http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			}
			return
		}
		var input struct {
			Server serverRecord `json:"server"`
			sshLoginInput
		}
		if err := decodeAPIJSON(writer, request, &input); err != nil {
			http.Error(writer, "服务器配置或登录凭据无效", http.StatusBadRequest)
			return
		}
		server := input.Server
		server.JournalUnit = ""
		server.IdentityFile = ""
		if err := server.validate(); err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		credential, err := input.sshLoginInput.credential(server.AuthMethod)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		identifier, err := randomID()
		if err != nil {
			http.Error(writer, "无法生成服务器 ID", http.StatusInternalServerError)
			return
		}
		server.ID = identifier
		server.credential = credential
		err = config.change(func(settings *localConfig) error {
			if len(settings.Servers) >= maxServers {
				return errors.New("服务器数量已达上限")
			}
			for _, existing := range settings.Servers {
				if strings.EqualFold(existing.Name, server.Name) {
					return errors.New("服务器名称已存在")
				}
			}
			settings.Servers = append(settings.Servers, server)
			return nil
		})
		if err != nil {
			http.Error(writer, "无法保存服务器配置", http.StatusInternalServerError)
			return
		}
		writeJSON(writer, http.StatusCreated, server)
	})
	mux.HandleFunc("/api/servers/host-fingerprint", func(writer http.ResponseWriter, request *http.Request) {
		if !validAPIRequest(writer, request, true) {
			return
		}
		var input struct {
			Address string `json:"address"`
			Port    int    `json:"port"`
		}
		if err := decodeAPIJSON(writer, request, &input); err != nil {
			http.Error(writer, "SSH 地址无效", http.StatusBadRequest)
			return
		}
		server := serverRecord{Name: "fingerprint", Address: input.Address, Port: input.Port, User: "probe"}
		if err := server.validate(); err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(request.Context(), 10*time.Second)
		defer cancel()
		fingerprint, err := fetchHostFingerprint(ctx, server.Address, server.Port)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(writer, http.StatusOK, map[string]string{"host_fingerprint": fingerprint})
	})
	mux.HandleFunc("/api/servers/", serverActionHandler(config, check))
	mux.HandleFunc("/api/model/models", func(writer http.ResponseWriter, request *http.Request) {
		if !validAPIRequest(writer, request, false) {
			return
		}
		models, err := fetchMagpieModels(request.Context(), request.URL.Query().Get("gateway"))
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(writer, http.StatusOK, models)
	})
	mux.HandleFunc("/api/model", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || !validAPIRequest(writer, request, true) {
			if request.Method != http.MethodPost {
				writer.Header().Set("Allow", "POST")
				http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			}
			return
		}
		var candidate modelConfig
		if err := decodeAPIJSON(writer, request, &candidate); err != nil {
			http.Error(writer, "模型配置无效", http.StatusBadRequest)
			return
		}
		gateway, err := validateMagpieGateway(candidate.Gateway)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		candidate.Gateway = gateway
		ctx, cancel := context.WithTimeout(request.Context(), 10*time.Second)
		models, err := fetchMagpieModels(ctx, candidate.Gateway)
		cancel()
		if err != nil {
			http.Error(writer, "无法连接本机 Magpie 或读取模型列表；未保存设置", http.StatusBadGateway)
			return
		}
		found := false
		for _, model := range models {
			if model.ID == candidate.Model {
				found = true
				break
			}
		}
		if !found {
			http.Error(writer, "所选模型不在 Magpie 返回的模型列表中", http.StatusBadRequest)
			return
		}
		if err := config.change(func(settings *localConfig) error {
			settings.Model = candidate
			return nil
		}); err != nil {
			http.Error(writer, "无法保存模型设置", http.StatusInternalServerError)
			return
		}
		writeJSON(writer, http.StatusOK, candidate)
	})
	mux.HandleFunc("/api/chat/preview", chatPreviewHandler(config, pending, collect))
	mux.HandleFunc("/api/chat/analyze", chatAnalyzeHandler(config, pending))
	conversations := &conversationStore{config: config}
	mux.HandleFunc("/api/chat/live", liveChatWithStore(conversations, collectLiveDiagnostics))
	mux.HandleFunc("/api/chat/conversations", conversationsHandler(conversations))
	mux.HandleFunc("/api/chat/rounds", chatRoundsHandler(conversations))
	mux.HandleFunc("/api/chat/evidence/delete", evidenceHandler(conversations))
	mux.HandleFunc("/api/chat/commands", commandExtractHandler(conversations))
	mux.HandleFunc("/api/command-blacklist", commandBlacklistHandler(config))
	mux.HandleFunc("/api/servers/operation/prepare", prepareOperationHandler(config, operations))
	mux.HandleFunc("/api/servers/operation/execute", executeOperationHandler(config, operations, executeOperation))
	return mux
}

func validPageRequest(writer http.ResponseWriter, request *http.Request) bool {
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		writer.Header().Set("Allow", "GET, HEAD")
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if request.Host != "127.0.0.1:8318" && request.Host != "localhost:8318" {
		http.Error(writer, "invalid host", http.StatusForbidden)
		return false
	}
	return true
}

func validAPIRequest(writer http.ResponseWriter, request *http.Request, modifying bool) bool {
	if request.Host != "127.0.0.1:8318" && request.Host != "localhost:8318" {
		http.Error(writer, "invalid host", http.StatusForbidden)
		return false
	}
	if modifying {
		if request.Method != http.MethodPost && request.Method != http.MethodDelete {
			writer.Header().Set("Allow", "POST, DELETE")
			http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			return false
		}
		if request.Header.Get("Origin") != "https://"+request.Host || request.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(writer, "cross-origin request rejected", http.StatusForbidden)
			return false
		}
		if request.Header.Get("Content-Type") != "application/json" {
			http.Error(writer, "application/json required", http.StatusUnsupportedMediaType)
			return false
		}
	} else if request.Method != http.MethodGet || request.Header.Get("Sec-Fetch-Site") == "cross-site" ||
		(request.Header.Get("Origin") != "" && request.Header.Get("Origin") != "https://"+request.Host) {
		http.Error(writer, "invalid local API request", http.StatusForbidden)
		return false
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	return true
}

func decodeAPIJSON(writer http.ResponseWriter, request *http.Request, target any) error {
	contents, err := readBounded(http.MaxBytesReader(writer, request.Body, 64<<10), 64<<10)
	if err != nil {
		return err
	}
	return decodeJSON(strings.NewReader(string(contents)), target, true)
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func writeLocalPage(writer http.ResponseWriter, request *http.Request, name string, data any) {
	if request.Method == http.MethodHead {
		writer.WriteHeader(http.StatusOK)
		return
	}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Set("Referrer-Policy", "no-referrer")
	writer.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' https:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	if err := appTemplates.ExecuteTemplate(writer, name, data); err != nil {
		http.Error(writer, "cannot render local application", http.StatusInternalServerError)
	}
}

func serveLocalAsset(name, contentType string) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if !validPageRequest(writer, request) {
			return
		}
		asset, err := assets.ReadFile(name)
		if err != nil {
			http.NotFound(writer, request)
			return
		}
		writer.Header().Set("Content-Type", contentType)
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		if request.Method == http.MethodGet {
			_, _ = writer.Write(asset)
		}
	}
}

func serverActionHandler(config *configStore, check func(context.Context, serverRecord) error) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if !validAPIRequest(writer, request, true) {
			return
		}
		path := strings.TrimPrefix(request.URL.Path, "/api/servers/")
		parts := strings.Split(strings.Trim(path, "/"), "/")
		if len(parts) < 1 || len(parts) > 2 || !serverIDPattern.MatchString(parts[0]) {
			http.NotFound(writer, request)
			return
		}
		if len(parts) == 1 && request.Method == http.MethodDelete {
			err := config.change(func(settings *localConfig) error {
				for index, server := range settings.Servers {
					if server.ID == parts[0] {
						settings.Servers = append(settings.Servers[:index], settings.Servers[index+1:]...)
						return nil
					}
				}
				return os.ErrNotExist
			})
			if errors.Is(err, os.ErrNotExist) {
				http.NotFound(writer, request)
			} else if err != nil {
				http.Error(writer, "无法更新服务器配置", http.StatusInternalServerError)
			} else {
				writer.WriteHeader(http.StatusNoContent)
			}
			return
		}
		if len(parts) != 2 || request.Method != http.MethodPost {
			http.NotFound(writer, request)
			return
		}
		if parts[1] == "helper" {
			deployHelperHandler(config, parts[0], writer, request)
			return
		}
		if parts[1] == "sandbox" {
			saveSandboxSettings(config, parts[0], writer, request)
			return
		}
		if parts[1] == "sandbox-test" {
			settings, err := config.load()
			if err != nil {
				http.Error(writer, "无法读取服务器配置", http.StatusInternalServerError)
				return
			}
			server, ok := settings.server(parts[0])
			if !ok {
				http.NotFound(writer, request)
				return
			}
			if err := testSandboxDiagnostic(request.Context(), server); err != nil {
				http.Error(writer, err.Error(), http.StatusBadGateway)
				return
			}
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		if parts[1] == "permission" {
			var input struct {
				Mode string `json:"access_mode"`
			}
			if err := decodeAPIJSON(writer, request, &input); err != nil || (input.Mode != "read_only" && input.Mode != "operations") {
				http.Error(writer, "请选择有效的服务器权限", http.StatusBadRequest)
				return
			}
			err := config.change(func(settings *localConfig) error {
				for index := range settings.Servers {
					if settings.Servers[index].ID == parts[0] {
						settings.Servers[index].AccessMode = input.Mode
						return nil
					}
				}
				return os.ErrNotExist
			})
			switch {
			case errors.Is(err, os.ErrNotExist):
				http.NotFound(writer, request)
			case err != nil:
				http.Error(writer, "无法更新服务器权限", http.StatusInternalServerError)
			default:
				writer.WriteHeader(http.StatusNoContent)
			}
			return
		}
		if parts[1] == "fingerprint" {
			var input struct {
				Fingerprint string `json:"host_fingerprint"`
			}
			if err := decodeAPIJSON(writer, request, &input); err != nil {
				http.Error(writer, "主机指纹格式无效", http.StatusBadRequest)
				return
			}
			fingerprint := strings.TrimSpace(input.Fingerprint)
			if !validHostFingerprint(fingerprint) {
				http.Error(writer, "请输入已核对的 SHA256 主机指纹", http.StatusBadRequest)
				return
			}
			err := config.change(func(settings *localConfig) error {
				for index := range settings.Servers {
					server := &settings.Servers[index]
					if server.ID == parts[0] && server.AuthMethod != "" {
						if server.HostFingerprint != fingerprint {
							server.helperHash = ""
						}
						server.HostFingerprint = fingerprint
						return nil
					}
				}
				return os.ErrNotExist
			})
			switch {
			case errors.Is(err, os.ErrNotExist):
				http.NotFound(writer, request)
			case err != nil:
				http.Error(writer, "无法保存 SSH 主机指纹", http.StatusInternalServerError)
			default:
				writer.WriteHeader(http.StatusNoContent)
			}
			return
		}
		if parts[1] == "credentials" {
			var login sshLoginInput
			if err := decodeAPIJSON(writer, request, &login); err != nil {
				http.Error(writer, "登录凭据无效", http.StatusBadRequest)
				return
			}
			err := config.setCredential(parts[0], login)
			var loginErr sshLoginError
			switch {
			case err == nil:
				writer.WriteHeader(http.StatusNoContent)
			case errors.Is(err, os.ErrNotExist):
				http.NotFound(writer, request)
			case errors.As(err, &loginErr):
				http.Error(writer, err.Error(), http.StatusBadRequest)
			default:
				http.Error(writer, "无法读取服务器配置", http.StatusInternalServerError)
			}
			return
		}
		if parts[1] != "test" {
			http.NotFound(writer, request)
			return
		}
		settings, err := config.load()
		if err != nil {
			http.Error(writer, "无法读取服务器配置", http.StatusInternalServerError)
			return
		}
		server, exists := settings.server(parts[0])
		if !exists {
			http.NotFound(writer, request)
			return
		}
		ctx, cancel := context.WithTimeout(request.Context(), 20*time.Second)
		defer cancel()
		if err := check(ctx, server); err != nil {
			var loginErr sshLoginError
			if errors.As(err, &loginErr) {
				http.Error(writer, err.Error(), http.StatusBadGateway)
			} else {
				http.Error(writer, "无法连接 SSH 或主机指纹不匹配；请核对网络和主机密钥", http.StatusBadGateway)
			}
			return
		}
		writeJSON(writer, http.StatusOK, map[string]string{"status": "connected"})
	}
}

type serverOperationRequest struct {
	ServerID string `json:"server_id"`
	Command  string `json:"command"`
}

func prepareOperationHandler(config *configStore, operations *operationStore) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writer.Header().Set("Allow", "POST")
			http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !validAPIRequest(writer, request, true) {
			return
		}
		var input serverOperationRequest
		if err := decodeAPIJSON(writer, request, &input); err != nil || !serverIDPattern.MatchString(input.ServerID) {
			http.Error(writer, "请求无效", http.StatusBadRequest)
			return
		}
		settings, err := config.load()
		if err != nil {
			http.Error(writer, "无法读取服务器配置", http.StatusInternalServerError)
			return
		}
		server, exists := settings.server(input.ServerID)
		if !exists {
			http.NotFound(writer, request)
			return
		}
		if server.AccessMode != "operations" {
			http.Error(writer, "该服务器仅有只读权限", http.StatusForbidden)
			return
		}
		operation := serverOperation{Command: input.Command}
		command, err := operation.command()
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		operation.Command = command
		if err := checkCommandBlacklist(command, settings.BlockedCommands); err != nil {
			http.Error(writer, err.Error(), http.StatusForbidden)
			return
		}
		identifier, err := operations.put(pendingOperation{
			serverID: server.ID, address: server.Address, port: server.Port, user: server.User,
			fingerprint: server.HostFingerprint, revision: server.revision, operation: operation,
		})
		if err != nil {
			http.Error(writer, "无法创建待确认操作", http.StatusServiceUnavailable)
			return
		}
		preview := map[string]any{
			"operation_id": identifier, "server_name": server.Name, "address": server.Address, "port": server.Port,
			"user": server.User, "command": command,
		}
		writeJSON(writer, http.StatusOK, preview)
	}
}

type operationEvent struct {
	Type    string `json:"type"`
	Text    string `json:"text,omitempty"`
	Data    []byte `json:"data,omitempty"`
	Current int    `json:"current,omitempty"` // 当前步骤
	Total   int    `json:"total,omitempty"`   // 总步骤数
	Stmt    string `json:"stmt,omitempty"`    // 当前语句
	Step    int    `json:"step,omitempty"`    // 失败步骤
	Code    int    `json:"code,omitempty"`    // 退出码
}

func executeOperationHandler(config *configStore, operations *operationStore, execute func(context.Context, serverRecord, serverOperation, io.Writer, io.Writer, func(operationEvent) error) error) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writer.Header().Set("Allow", "POST")
			http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !validAPIRequest(writer, request, true) {
			return
		}
		var input struct {
			OperationID string `json:"operation_id"`
		}
		if err := decodeAPIJSON(writer, request, &input); err != nil || !serverIDPattern.MatchString(input.OperationID) {
			http.Error(writer, "待确认操作无效", http.StatusBadRequest)
			return
		}
		operation, exists := operations.take(input.OperationID)
		if !exists {
			http.Error(writer, "确认已过期或已使用，请重新预览操作", http.StatusGone)
			return
		}
		settings, err := config.load()
		if err != nil {
			http.Error(writer, "无法读取服务器配置", http.StatusInternalServerError)
			return
		}
		server, exists := settings.server(operation.serverID)
		if !exists || server.AccessMode != "operations" {
			http.Error(writer, "服务器不存在或已切换为只读权限", http.StatusGone)
			return
		}
		if err := checkCommandBlacklist(operation.operation.Command, settings.BlockedCommands); err != nil {
			http.Error(writer, err.Error(), http.StatusForbidden)
			return
		}
		if server.Address != operation.address || server.Port != operation.port || server.User != operation.user || server.HostFingerprint != operation.fingerprint {
			http.Error(writer, "SSH 连接设置已变更，请重新预览操作", http.StatusConflict)
			return
		}
		if server.revision != operation.revision {
			http.Error(writer, "本地配置或 SSH 凭据已更新，请重新预览操作", http.StatusGone)
			return
		}
		ctx, cancel := context.WithTimeout(request.Context(), 5*time.Minute)
		defer cancel()
		if _, ok := writer.(http.Flusher); !ok {
			http.Error(writer, "当前连接无法传输流式输出", http.StatusInternalServerError)
			return
		}
		writer.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		encoder := json.NewEncoder(writer)
		controller := http.NewResponseController(writer)
		emit := func(event operationEvent) error {
			if err := encoder.Encode(event); err != nil {
				cancel()
				return err
			}
			if err := controller.Flush(); err != nil {
				cancel()
				return err
			}
			return nil
		}
		if err := emit(operationEvent{Type: "status", Text: "正在连接 SSH 并执行命令…"}); err != nil {
			return
		}
		var outputMu sync.Mutex
		remaining := 512 << 10
		truncated := false
		stream := func(kind string) io.Writer {
			return sshOutputWriter(func(data []byte) (int, error) {
				outputMu.Lock()
				defer outputMu.Unlock()
				if err := ctx.Err(); err != nil {
					return 0, err
				}
				count := min(len(data), remaining)
				if count > 0 {
					if err := emit(operationEvent{Type: kind, Data: data[:count]}); err != nil {
						return 0, err
					}
					remaining -= count
				}
				if count < len(data) && !truncated {
					truncated = true
					if err := emit(operationEvent{Type: "notice", Text: "输出超过 512 KiB，后续输出已省略，命令仍在执行。"}); err != nil {
						return count, err
					}
				}
				return len(data), nil
			})
		}
		emitStep := func(event operationEvent) error {
			outputMu.Lock()
			defer outputMu.Unlock()
			return emit(event)
		}
		err = execute(ctx, server, operation.operation, stream("stdout"), stream("stderr"), emitStep)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return
			}
			text := "远端命令执行失败：" + err.Error()
			var loginErr sshLoginError
			if errors.As(err, &loginErr) {
				text = loginErr.Error()
			}
			if errors.Is(err, context.DeadlineExceeded) {
				text = "操作超时，结果未确认。请先核对目标当前状态。"
			}
			_ = emit(operationEvent{Type: "error", Text: text})
			return
		}
		_ = emit(operationEvent{Type: "done"})
	}
}

func chatPreviewHandler(config *configStore, pending *previewStore, collect func(context.Context, serverRecord) (logSummary, error)) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writer.Header().Set("Allow", "POST")
			http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !validAPIRequest(writer, request, true) {
			return
		}
		var input struct {
			ServerID string `json:"server_id"`
			Question string `json:"question"`
		}
		if err := decodeAPIJSON(writer, request, &input); err != nil || !serverIDPattern.MatchString(input.ServerID) || strings.TrimSpace(input.Question) == "" || len([]rune(input.Question)) > 4000 {
			http.Error(writer, "请选择服务器并输入不超过 4000 字的分析问题", http.StatusBadRequest)
			return
		}
		settings, err := config.load()
		if err != nil {
			http.Error(writer, "无法读取服务器配置", http.StatusInternalServerError)
			return
		}
		server, exists := settings.server(input.ServerID)
		if !exists {
			http.NotFound(writer, request)
			return
		}
		if _, err := validateMagpieGateway(settings.Model.Gateway); err != nil || !validModelID(settings.Model.Model) {
			http.Error(writer, "请先保存 Magpie 网关和模型设置", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(request.Context(), 20*time.Second)
		defer cancel()
		summary, err := collect(ctx, server)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				http.Error(writer, "读取日志超时", http.StatusGatewayTimeout)
			} else {
				http.Error(writer, err.Error(), http.StatusBadGateway)
			}
			return
		}
		preview := pendingPreview{serverID: server.ID, question: strings.TrimSpace(input.Question), model: settings.Model, summary: summary}
		previewID, err := pending.put(preview)
		if err != nil {
			http.Error(writer, "无法创建待确认预览", http.StatusServiceUnavailable)
			return
		}
		writeJSON(writer, http.StatusOK, map[string]any{
			"preview_id": previewID, "server_name": server.Name,
			"question": preview.question, "summary": summary,
			"gateway": settings.Model.Gateway, "model": settings.Model.Model,
			"expires_in_seconds": 300,
		})
	}
}

func chatAnalyzeHandler(config *configStore, pending *previewStore) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writer.Header().Set("Allow", "POST")
			http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !validAPIRequest(writer, request, true) {
			return
		}
		var input struct {
			PreviewID string `json:"preview_id"`
		}
		if err := decodeAPIJSON(writer, request, &input); err != nil || !serverIDPattern.MatchString(input.PreviewID) {
			http.Error(writer, "分析预览已失效或请求无效", http.StatusBadRequest)
			return
		}
		preview, exists := pending.take(input.PreviewID)
		if !exists {
			http.Error(writer, "预览已过期或已使用，请重新创建", http.StatusGone)
			return
		}
		settings, err := config.load()
		if err != nil {
			http.Error(writer, "无法读取模型设置", http.StatusInternalServerError)
			return
		}
		if _, exists := settings.server(preview.serverID); !exists {
			http.Error(writer, "服务器配置已删除，请重新选择", http.StatusGone)
			return
		}
		if settings.Model != preview.model {
			http.Error(writer, "模型设置已变化，请重新预览", http.StatusConflict)
			return
		}
		ctx, cancel := context.WithTimeout(request.Context(), 95*time.Second)
		defer cancel()
		answer, err := analyzeWithMagpie(ctx, preview.model, preview.question, preview.summary)
		if err != nil {
			status := http.StatusBadGateway
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				status = http.StatusGatewayTimeout
			}
			http.Error(writer, err.Error(), status)
			return
		}
		writeJSON(writer, http.StatusOK, map[string]string{"answer": answer, "model": settings.Model.Model})
	}
}
