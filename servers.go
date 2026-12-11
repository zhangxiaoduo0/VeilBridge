package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"mvdan.cc/sh/v3/syntax"
)

const maxServers = 500

var serverIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)
var sshUserPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
var hostPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

type serverRecord struct {
	ID              string `json:"id,omitempty"`
	Name            string `json:"name"`
	Address         string `json:"address"`
	Port            int    `json:"port"`
	User            string `json:"user"`
	AuthMethod      string `json:"auth_method,omitempty"`
	AccessMode      string `json:"access_mode"`
	HostFingerprint string `json:"host_fingerprint,omitempty"`
	JournalUnit     string `json:"journal_unit,omitempty"`
	IdentityFile    string `json:"identity_file,omitempty"`
	credential      sshCredential
	diagnostic      *sandboxIdentity
	helperHash      string
	revision        uint64
}

func (server *serverRecord) validate() error {
	server.Name = strings.TrimSpace(server.Name)
	server.Address = strings.TrimSpace(server.Address)
	server.User = strings.TrimSpace(server.User)
	server.IdentityFile = strings.TrimSpace(server.IdentityFile)
	server.HostFingerprint = strings.TrimSpace(server.HostFingerprint)
	if server.Name == "" || len([]rune(server.Name)) > 80 || strings.ContainsAny(server.Name, "\r\n\x00") {
		return errors.New("服务器名称需为 1–80 个字符")
	}
	if !hostPattern.MatchString(server.Address) && net.ParseIP(server.Address) == nil {
		return errors.New("请输入不含端口的 IP 地址或主机名")
	}
	if !sshUserPattern.MatchString(server.User) || server.Port < 1 || server.Port > 65535 {
		return errors.New("SSH 用户或端口无效")
	}
	if server.AuthMethod != "" && server.AuthMethod != "password" && server.AuthMethod != "key" {
		return errors.New("请选择密码或私钥登录")
	}
	if server.AccessMode == "" {
		server.AccessMode = "read_only"
	}
	if server.AccessMode != "read_only" && server.AccessMode != "operations" {
		return errors.New("请选择只读或操作权限")
	}
	if server.HostFingerprint != "" && !validHostFingerprint(server.HostFingerprint) {
		return errors.New("SSH 主机指纹应为 SHA256 格式")
	}
	if server.AuthMethod == "" && server.IdentityFile != "" && (!filepath.IsAbs(server.IdentityFile) || strings.ContainsAny(server.IdentityFile, "\r\n\x00%")) {
		return errors.New("旧配置中的 SSH 私钥路径无效")
	}
	return nil
}

type serverOperation struct {
	Command string `json:"command"`
}

func (operation serverOperation) command() (string, error) {
	command := strings.TrimSpace(operation.Command)
	if command == "" || len(command) > 8192 || strings.ContainsRune(command, '\x00') {
		return "", errors.New("请输入不超过 8192 字节的远程命令")
	}
	return command, nil
}

func executeOperation(ctx context.Context, server serverRecord, operation serverOperation, stdout, stderr io.Writer, emitEvent func(operationEvent) error) error {
	if server.AccessMode != "operations" {
		return errors.New("此服务器配置为只读权限")
	}
	command, err := operation.command()
	if err != nil {
		return err
	}
	if !strings.Contains(command, "\n") {
		return runSSHCommand(ctx, server, command, stdout, stderr)
	}
	statements, err := splitShellStatements(command)
	if err != nil {
		return fmt.Errorf("解析多行命令失败：%w", err)
	}

	steps := newStepWriter(stdout, statements, emitEvent)
	err = runSSHCommand(ctx, server, buildStepScript(statements), steps, stderr)
	if err != nil {
		if ctx.Err() == nil && steps.current > 0 {
			_ = emitEvent(operationEvent{Type: "exec-fail", Step: steps.current, Code: extractExitCode(err)})
		}
		return err
	}
	return nil
}

type shellStatement struct {
	Text string
}

func splitShellStatements(src string) ([]shellStatement, error) {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "")
	if err != nil {
		return nil, err
	}
	var result []shellStatement
	for index, stmt := range file.Stmts {
		start, end := stmt.Pos().Offset(), stmt.End().Offset()
		if stmt.Background {
			return nil, errors.New("逐步执行不支持后台命令（&）")
		}
		syntax.Walk(stmt, func(node syntax.Node) bool {
			if redir, ok := node.(*syntax.Redirect); ok && redir.Hdoc != nil && redir.ClosePos.IsValid() {
				closeOffset := redir.ClosePos.Offset()
				lineEnd := strings.IndexByte(src[closeOffset:], '\n')
				if lineEnd < 0 {
					end = max(end, uint(len(src)))
				} else {
					end = max(end, closeOffset+uint(lineEnd))
				}
			}
			return true
		})
		if index+1 < len(file.Stmts) && end > file.Stmts[index+1].Pos().Offset() {
			return nil, errors.New("请将 heredoc 后的下一条命令写在结束标记之后")
		}
		text := strings.TrimSpace(src[start:end])
		result = append(result, shellStatement{Text: text})
	}
	return result, nil
}

const stepMarker = '\x1e'

func buildStepScript(statements []shellStatement) string {
	var script strings.Builder
	script.WriteString("set -e\n")
	for index, stmt := range statements {
		fmt.Fprintf(&script, "printf '\\036%%d\\n' %d\n", index+1)
		script.WriteString(stmt.Text)
		script.WriteString("\n")
		script.WriteString("case $? in 0) ;; *) exit $? ;; esac\n")
	}
	return script.String()
}

type stepWriter struct {
	output     io.Writer
	statements []shellStatement
	emit       func(operationEvent) error
	pending    []byte
	current    int
}

func newStepWriter(output io.Writer, statements []shellStatement, emit func(operationEvent) error) *stepWriter {
	return &stepWriter{output: output, statements: statements, emit: emit}
}

func (writer *stepWriter) Write(data []byte) (int, error) {
	written := len(data)
	writer.pending = append(writer.pending, data...)
	for {
		start := bytes.IndexByte(writer.pending, stepMarker)
		if start < 0 {
			if len(writer.pending) > 0 {
				if _, err := writer.output.Write(writer.pending); err != nil {
					return 0, err
				}
				writer.pending = nil
			}
			return written, nil
		}
		if start > 0 {
			if _, err := writer.output.Write(writer.pending[:start]); err != nil {
				return 0, err
			}
			writer.pending = writer.pending[start:]
		}
		end := bytes.IndexByte(writer.pending, '\n')
		if end < 0 {
			return written, nil
		}
		line := writer.pending[:end+1]
		number, parseErr := strconv.Atoi(strings.TrimSpace(string(line[1 : len(line)-1])))
		if parseErr != nil || number < 1 || number > len(writer.statements) {
			if _, err := writer.output.Write(line); err != nil {
				return 0, err
			}
			writer.pending = writer.pending[end+1:]
			continue
		}
		writer.pending = append([]byte(nil), writer.pending[end+1:]...)
		writer.current = number
		if err := writer.emit(operationEvent{Type: "exec-step", Current: number, Total: len(writer.statements), Stmt: writer.statements[number-1].Text}); err != nil {
			return 0, err
		}
	}
}

func extractExitCode(err error) int {
	var processErr *exec.ExitError
	if errors.As(err, &processErr) {
		return processErr.ExitCode()
	}
	var sshErr *ssh.ExitError
	if errors.As(err, &sshErr) {
		return sshErr.ExitStatus()
	}
	return 1
}

type localConfig struct {
	Servers         []serverRecord `json:"servers"`
	Model           modelConfig    `json:"model"`
	BlockedCommands []string       `json:"blocked_commands,omitempty"`
}

type storedLocalConfig struct {
	Servers         []storedServerRecord `json:"servers"`
	Model           modelConfig          `json:"model"`
	BlockedCommands []string             `json:"blocked_commands,omitempty"`
}

type storedServerRecord struct {
	serverRecord
	Credential *storedCredential `json:"credential,omitempty"`
	Diagnostic *sandboxIdentity  `json:"diagnostic,omitempty"`
	HelperHash string            `json:"helper_sha256,omitempty"`
}

type configStore struct {
	mu          sync.Mutex
	path        string
	credentials map[string]sshCredential
	sealer      configSealer
	revision    uint64
}

func (store *configStore) load() (localConfig, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.read()
}

func (store *configStore) read() (localConfig, error) {
	config := localConfig{Servers: []serverRecord{}, Model: modelConfig{Gateway: defaultMagpieGateway}}
	contents, err := store.readContents()
	if errors.Is(err, os.ErrNotExist) {
		return config, nil
	}
	if err != nil {
		return config, err
	}
	if _, err := store.decode(contents, &config); err != nil {
		return config, err
	}
	if config.Servers == nil {
		config.Servers = []serverRecord{}
	}
	if config.Model.Gateway == "" {
		config.Model.Gateway = defaultMagpieGateway
	}
	for index := range config.Servers {
		server := &config.Servers[index]
		if server.AccessMode == "" {
			server.AccessMode = "read_only"
		}
		if credential, exists := store.credentials[server.ID]; exists {
			server.credential = credential
		}
		server.revision = store.revision
	}
	sort.SliceStable(config.Servers, func(left, right int) bool {
		return strings.ToLower(config.Servers[left].Name) < strings.ToLower(config.Servers[right].Name)
	})
	for _, server := range config.Servers {
		if !server.credential.secret.empty() {
			if store.credentials == nil {
				store.credentials = make(map[string]sshCredential)
			}
			store.credentials[server.ID] = server.credential
		}
	}
	return config, nil
}

func (store *configStore) readContents() ([]byte, error) {
	file, err := os.Open(store.path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readBounded(file, 4<<20)
}

func (store *configStore) decode(contents []byte, config *localConfig) (bool, error) {
	var envelope sealedConfig
	encrypted := json.Unmarshal(contents, &envelope) == nil && envelope.Version != 0
	if encrypted {
		sealer, err := store.configSealer()
		if err != nil {
			return true, err
		}
		plaintext, err := envelope.decrypt(sealer)
		if err != nil {
			return true, fmt.Errorf("无法用当前系统账户解密本地配置；请确认正在使用原账户及其数据密钥：%w", err)
		}
		contents = plaintext
	}
	var stored storedLocalConfig
	if err := decodeJSON(bytes.NewReader(contents), &stored, true); err != nil {
		return encrypted, err
	}
	config.Servers = make([]serverRecord, 0, len(stored.Servers))
	config.Model = stored.Model
	config.BlockedCommands = stored.BlockedCommands
	for _, entry := range stored.Servers {
		server := entry.serverRecord
		server.diagnostic = entry.Diagnostic
		server.helperHash = entry.HelperHash
		if entry.Credential != nil && !entry.Credential.empty() {
			if credential, err := entry.Credential.credential(server.AuthMethod); err == nil {
				server.credential = credential
			}
		}
		config.Servers = append(config.Servers, server)
	}
	return encrypted, nil
}

func (store *configStore) configSealer() (configSealer, error) {
	if store.sealer == nil {
		sealer, err := dataKeyLoader()
		if err != nil {
			return nil, err
		}
		store.sealer = sealer
	}
	return store.sealer, nil
}

func (store *configStore) migrate() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	contents, err := store.readContents()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var config localConfig
	encrypted, err := store.decode(contents, &config)
	if err != nil || encrypted {
		return err
	}
	return store.writeSealed(config)
}

func (store *configStore) change(edit func(*localConfig) error) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	config, err := store.read()
	if err != nil {
		return err
	}
	if err := edit(&config); err != nil {
		return err
	}
	if err := store.writeSealed(config); err != nil {
		return err
	}
	store.revision++
	store.credentials = make(map[string]sshCredential)
	for _, server := range config.Servers {
		if !server.credential.secret.empty() {
			store.credentials[server.ID] = server.credential
		}
	}
	return nil
}

func (store *configStore) writeSealed(config localConfig) error {
	sealer, err := store.configSealer()
	if err != nil {
		return err
	}
	stored := storedLocalConfig{Servers: make([]storedServerRecord, 0, len(config.Servers)), Model: config.Model, BlockedCommands: config.BlockedCommands}
	for _, server := range config.Servers {
		entry := storedServerRecord{serverRecord: server, Diagnostic: server.diagnostic, HelperHash: server.helperHash}
		if !server.credential.secret.empty() {
			secret := server.credential.secret
			entry.Credential = &secret
		}
		stored.Servers = append(stored.Servers, entry)
	}
	plaintext, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return err
	}
	envelope, err := sealConfig(sealer, plaintext)
	if err != nil {
		return err
	}
	contents, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return err
	}
	directory := filepath.Dir(store.path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".veilbridge-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(contents)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), store.path)
}

func (store *configStore) setCredential(identifier string, input sshLoginInput) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	config, err := store.read()
	if err != nil {
		return err
	}
	server, exists := config.server(identifier)
	if !exists {
		return os.ErrNotExist
	}
	credential, err := input.credential(server.AuthMethod)
	if err != nil {
		return err
	}
	if store.credentials == nil {
		store.credentials = make(map[string]sshCredential)
	}
	store.credentials[identifier] = credential
	for index := range config.Servers {
		if config.Servers[index].ID == identifier {
			config.Servers[index].credential = credential
		}
	}
	if err := store.writeSealed(config); err != nil {
		delete(store.credentials, identifier)
		return err
	}
	store.revision++
	return nil
}

func (config localConfig) server(identifier string) (serverRecord, bool) {
	for _, server := range config.Servers {
		if server.ID == identifier {
			return server, true
		}
	}
	return serverRecord{}, false
}

func randomID() (string, error) {
	var identifier [16]byte
	_, err := rand.Read(identifier[:])
	return hex.EncodeToString(identifier[:]), err
}

func readBounded(reader io.Reader, limit int64) ([]byte, error) {
	contents, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err == nil && int64(len(contents)) > limit {
		return nil, errors.New("数据超出大小限制")
	}
	return contents, err
}

type journalEntry struct {
	Priority string `json:"PRIORITY"`
	Message  any    `json:"MESSAGE"`
}

type logSummary struct {
	Entries    int            `json:"entries"`
	Priorities map[string]int `json:"priorities"`
	Categories map[string]int `json:"categories"`
}

var logCategories = []struct {
	Name  string
	Terms []string
}{
	{"timeout", []string{"timeout", "timed out", "deadline exceeded"}},
	{"connection_failure", []string{"connection refused", "connection reset", "broken pipe", "unreachable"}},
	{"permission_failure", []string{"permission denied", "access denied", "unauthorized"}},
	{"resource_exhaustion", []string{"out of memory", "no space left", "too many open files"}},
	{"http_5xx", []string{" 500 ", " 502 ", " 503 ", " 504 ", "bad gateway", "service unavailable"}},
}

func summarizeJournal(contents []byte) (logSummary, error) {
	summary := logSummary{Priorities: map[string]int{}, Categories: map[string]int{}}
	decoder := json.NewDecoder(bytes.NewReader(contents))
	for {
		var entry journalEntry
		if err := decoder.Decode(&entry); errors.Is(err, io.EOF) {
			return summary, nil
		} else if err != nil || len(entry.Priority) != 1 || entry.Priority[0] < '0' || entry.Priority[0] > '4' || summary.Entries >= 120 {
			return logSummary{}, errors.New("服务器返回的日志格式异常")
		}
		summary.Entries++
		summary.Priorities[entry.Priority]++
		message, _ := entry.Message.(string)
		message = strings.ToLower(message)
		matched := false
		for _, category := range logCategories {
			for _, term := range category.Terms {
				if strings.Contains(message, term) {
					summary.Categories[category.Name]++
					matched = true
					break
				}
			}
		}
		if !matched {
			summary.Categories["unclassified"]++
		}
	}
}

type sshOutputWriter func([]byte) (int, error)

func (write sshOutputWriter) Write(data []byte) (int, error) { return write(data) }

func runSSH(parent context.Context, server serverRecord, remoteCommand string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, 18*time.Second)
	defer cancel()
	var output bytes.Buffer
	var tooLarge bool
	stdout := sshOutputWriter(func(data []byte) (int, error) {
		if output.Len()+len(data) > 256<<10 {
			tooLarge = true
			cancel()
			return 0, errors.New("数据超出大小限制")
		}
		return output.Write(data)
	})
	err := runSSHCommand(ctx, server, remoteCommand, stdout, io.Discard)
	if tooLarge {
		return nil, errors.New("数据超出大小限制")
	}
	return output.Bytes(), err
}

func runSSHCommand(ctx context.Context, server serverRecord, remoteCommand string, stdout, stderr io.Writer) error {
	if err := server.validate(); err != nil {
		return err
	}
	if server.AuthMethod != "" {
		return runCredentialSSH(ctx, server, remoteCommand, nil, stdout, stderr)
	}
	args := []string{"-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "PermitLocalCommand=no", "-o", "ConnectTimeout=8", "-p", fmt.Sprint(server.Port), "-l", server.User}
	if server.IdentityFile != "" {
		args = append(args, "-i", server.IdentityFile, "-o", "IdentitiesOnly=yes")
	}
	command := exec.CommandContext(ctx, "ssh", append(args, "--", server.Address, remoteCommand)...)
	command.WaitDelay = time.Second
	command.Stdout, command.Stderr = stdout, stderr
	err := command.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

const journalCommand = "LC_ALL=C journalctl --quiet --no-pager --since '30 minutes ago' --lines=120 --priority=warning --output=json --output-fields=PRIORITY,MESSAGE"

func collectJournal(ctx context.Context, server serverRecord) (logSummary, error) {
	contents, err := runSSH(ctx, server, journalCommand)
	var loginErr sshLoginError
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &loginErr) {
		return logSummary{}, err
	}
	if err != nil {
		return logSummary{}, errors.New("无法读取服务器日志，请检查 SSH、journalctl 及账户的日志读取权限")
	}
	return summarizeJournal(contents)
}

func testSSH(ctx context.Context, server serverRecord) error {
	contents, err := runSSH(ctx, server, "printf 'VEILBRIDGE_SSH_OK\\n'")
	if err == nil && strings.TrimSpace(string(contents)) != "VEILBRIDGE_SSH_OK" {
		return errors.New("unexpected SSH probe response")
	}
	return err
}
