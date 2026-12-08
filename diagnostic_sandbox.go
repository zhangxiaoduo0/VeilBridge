package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const sandboxSSHCommand = "/usr/local/libexec/veilbridge-diagnostics"
const sandboxDiagnosticScope = "sandbox_os"
const sandboxQuerySSHCommand = "/usr/local/libexec/veilbridge-readonly"
const sandboxQueryToolName = "query_diagnostic_evidence"
const liveStateToolName = "read_live_diagnostic_state"
const maxDiagnosticOutput = 16 << 10

var osIDPattern = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)
var osVersionPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]{0,64}$`)

type sandboxIdentity struct {
	User         string           `json:"user"`
	Credential   storedCredential `json:"credential"`
	AllowQueries bool             `json:"allow_queries,omitempty"`
}

func (server serverRecord) SandboxEnabled() bool {
	return server.diagnostic != nil
}

func (server serverRecord) sandboxQueriesEnabled() bool {
	return server.diagnostic != nil && server.diagnostic.AllowQueries
}

func saveSandboxSettings(store *configStore, serverID string, writer http.ResponseWriter, request *http.Request) {
	var input struct {
		Disable      bool   `json:"disable"`
		User         string `json:"user"`
		AllowQueries bool   `json:"allow_queries"`
		sshLoginInput
	}
	if decodeAPIJSON(writer, request, &input) != nil {
		http.Error(writer, "沙箱配置无效", http.StatusBadRequest)
		return
	}
	var identity *sandboxIdentity
	if !input.Disable {
		input.User = strings.TrimSpace(input.User)
		if !sshUserPattern.MatchString(input.User) || input.User == "root" {
			http.Error(writer, "请输入独立的非 root 诊断账户", http.StatusBadRequest)
			return
		}
		credential, err := input.sshLoginInput.credential("key")
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		identity = &sandboxIdentity{User: input.User, Credential: credential.secret, AllowQueries: input.AllowQueries}
	}
	err := store.change(func(settings *localConfig) error {
		for index := range settings.Servers {
			server := &settings.Servers[index]
			if server.ID == serverID {
				if identity != nil && (server.User == identity.User || !validHostFingerprint(server.HostFingerprint)) {
					return sshLoginError("诊断账户必须与原 SSH 账户不同，且需先登记已核对的主机指纹")
				}
				server.diagnostic = identity
				return nil
			}
		}
		return os.ErrNotExist
	})
	var invalid sshLoginError
	switch {
	case errors.Is(err, os.ErrNotExist):
		http.Error(writer, "服务器不存在", http.StatusNotFound)
	case errors.As(err, &invalid):
		http.Error(writer, err.Error(), http.StatusBadRequest)
	case err != nil:
		http.Error(writer, "无法保存沙箱配置", http.StatusInternalServerError)
	default:
		writer.WriteHeader(http.StatusNoContent)
	}
}

func diagnosticSSHServer(server serverRecord) (serverRecord, error) {
	identity := server.diagnostic
	if identity == nil || !sshUserPattern.MatchString(identity.User) || identity.User == "root" || identity.User == server.User || !validHostFingerprint(server.HostFingerprint) {
		return serverRecord{}, errors.New("未配置独立沙箱账户或已核验的主机指纹")
	}
	credential, err := identity.Credential.credential("key")
	if err != nil {
		return serverRecord{}, errors.New("沙箱诊断私钥不可用，请重新登记")
	}
	server.User, server.AuthMethod, server.IdentityFile, server.credential = identity.User, "key", "", credential
	return server, nil
}

func collectSandboxOS(ctx context.Context, server serverRecord) (string, error) {
	server, err := diagnosticSSHServer(server)
	if err != nil {
		return "", err
	}
	output, err := runSSH(ctx, server, sandboxSSHCommand)
	var loginErr sshLoginError
	if errors.As(err, &loginErr) {
		return "", fmt.Errorf("沙箱 SSH：%w", err)
	}
	if err != nil {
		return "", errors.New("沙箱不可用，未通过普通 SSH 回退执行；请检查远端启动器和 Bubblewrap")
	}
	var report struct {
		Version   int    `json:"version"`
		ID        string `json:"id"`
		VersionID string `json:"version_id"`
	}
	if len(output) > 512 || decodeJSON(strings.NewReader(string(output)), &report, true) != nil || report.Version != 1 ||
		!osIDPattern.MatchString(report.ID) || !osVersionPattern.MatchString(report.VersionID) {
		return "", errors.New("沙箱报告格式无效，未转发原始输出")
	}
	encoded, err := json.Marshal(report)
	return string(encoded), err
}

type diagnosticRequest struct {
	Kind   string `json:"kind"`
	Script string `json:"script,omitempty"`
	Unit   string `json:"unit,omitempty"`
}

var diagnosticUnitPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,119}\.service$`)

func (input diagnosticRequest) valid() bool {
	switch input.Kind {
	case "query":
		return input.Unit == "" && strings.TrimSpace(input.Script) != "" && len(input.Script) <= 4096 && utf8.ValidString(input.Script) && !strings.ContainsRune(input.Script, 0)
	case "service":
		return input.Script == "" && diagnosticUnitPattern.MatchString(input.Unit)
	case "services", "ports", "mounts":
		return input.Script == "" && input.Unit == ""
	}
	return false
}

type diagnosticReport struct {
	Version   int    `json:"version"`
	ExitCode  *int   `json:"exit_code"`
	Output    string `json:"output"`
	Truncated bool   `json:"truncated"`
}

func runSandboxDiagnostic(parent context.Context, server serverRecord, input diagnosticRequest) (string, error) {
	if !server.sandboxQueriesEnabled() || !input.valid() {
		return "", errors.New("未启用隔离查询或参数无效")
	}
	server, err := diagnosticSSHServer(server)
	if err != nil {
		return "", err
	}
	if err := server.validate(); err != nil {
		return "", err
	}
	payload, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(parent, 22*time.Second)
	defer cancel()
	var output bytes.Buffer
	stdout := sshOutputWriter(func(data []byte) (int, error) {
		if output.Len()+len(data) > 128<<10 {
			cancel()
			return 0, errors.New("诊断响应超出大小限制")
		}
		return output.Write(data)
	})
	if err := runCredentialSSH(ctx, server, sandboxQuerySSHCommand, bytes.NewReader(payload), stdout, io.Discard); err != nil {
		var loginErr sshLoginError
		if errors.As(err, &loginErr) {
			return "", fmt.Errorf("诊断 SSH：%w", err)
		}
		return "", errors.New("隔离诊断不可用，未通过普通 SSH 回退执行")
	}
	var report diagnosticReport
	if decodeJSON(&output, &report, true) != nil || report.Version != 2 || report.ExitCode == nil || *report.ExitCode < 0 || *report.ExitCode > 255 || len(report.Output) > maxDiagnosticOutput {
		return "", errors.New("隔离诊断响应无效，未转发原始输出")
	}
	report.Output = strings.Map(func(char rune) rune {
		if char != '\n' && char != '\t' && unicode.IsControl(char) {
			return -1
		}
		return char
	}, report.Output)
	encoded, err := json.Marshal(report)
	return string(encoded), err
}

func testSandboxDiagnostic(ctx context.Context, server serverRecord) error {
	if !server.sandboxQueriesEnabled() {
		_, err := collectSandboxOS(ctx, server)
		return err
	}
	const marker = "VEILBRIDGE_READONLY_OK"
	output, err := runSandboxDiagnostic(ctx, server, diagnosticRequest{Kind: "query", Script: "printf '" + marker + "'"})
	if err != nil {
		return err
	}
	var report diagnosticReport
	if json.Unmarshal([]byte(output), &report) != nil || report.ExitCode == nil || *report.ExitCode != 0 || report.Truncated || report.Output != marker {
		return errors.New("隔离查询未通过探测，检查 Bubblewrap、libseccomp 及证据目录权限")
	}
	return nil
}
