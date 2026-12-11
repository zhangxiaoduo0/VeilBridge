package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"openstudy/internal/hosthelper"
)

//go:embed helperbin
var helperBinaries embed.FS

const helperDir = ".veilbridge-helpers"
const helperDiscovery = `PATH=/usr/bin:/bin; export PATH; uname -sm && id -u && printf '%s\n' "$HOME"`

var helperHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var helperDeployments sync.Map

func helperAvailable() bool {
	_, amd64 := fs.Stat(helperBinaries, "helperbin/veilbridge-helper-linux-amd64")
	_, arm64 := fs.Stat(helperBinaries, "helperbin/veilbridge-helper-linux-arm64")
	return amd64 == nil || arm64 == nil
}

func (server serverRecord) HelperInstalled() bool {
	return server.AuthMethod != "" && validHostFingerprint(server.HostFingerprint) && serverIDPattern.MatchString(server.ID) && helperHashPattern.MatchString(server.helperHash)
}

func (server serverRecord) helperFilename() string { return "helper-" + server.ID }

func helperExec(file, digest string) string {
	return fmt.Sprintf(`PATH=/usr/bin:/bin; export PATH; entry="$HOME/%s/%s"; [ -f "$entry" ] && [ ! -L "$entry" ] && value=$(sha256sum < "$entry") && [ "${value%%%% *}" = '%s' ] && exec "$entry"`, helperDir, file, digest)
}

type helperOutput struct {
	buffer bytes.Buffer
	limit  int
}

func (output *helperOutput) Write(data []byte) (int, error) {
	limit := output.limit
	if limit == 0 {
		limit = hosthelper.MaxReport
	}
	if output.buffer.Len()+len(data) > limit {
		return 0, errors.New("helper output exceeds byte limit")
	}
	return output.buffer.Write(data)
}

func fetchHelperReport(client *ssh.Client, file, digest string, input hosthelper.Request) (hosthelper.Report, error) {
	var result hosthelper.Report
	if !input.Valid() {
		return result, errors.New("只读助手查询参数无效")
	}
	payload, err := json.Marshal(input)
	if err != nil {
		return result, err
	}
	var output helperOutput
	if input.IncludeEvidence {
		output.limit = hosthelper.MaxReport + (hosthelper.MaxEvidence+2)/3*4
	}
	if err := runSSHSession(client, helperExec(file, digest), bytes.NewReader(payload), &output, io.Discard); err != nil {
		var exit *ssh.ExitError
		if errors.As(err, &exit) && exit.ExitStatus() == 2 && (input.Kind == "disk_evidence" || input.Kind == "host_query" || input.Kind == "deleted_files" || input.Kind == "process") {
			return result, errors.New("当前服务器的助手版本不支持此查询，请在服务器列表点击“更新只读助手”")
		}
		return result, errors.New("助手未能运行，请检查账户权限并更新只读助手")
	}
	if hosthelper.Decode(&output.buffer, &result) != nil || result.Version != hosthelper.Version || result.Kind != input.Kind || result.CollectedAt.IsZero() ||
		len(result.Evidence) > hosthelper.MaxEvidence || (!input.IncludeEvidence && len(result.Evidence) != 0) || len(result.Data) > hosthelper.MaxReport-1024 {
		return result, errors.New("只读助手报告不兼容或格式无效")
	}
	switch result.Status {
	case "ok", "unavailable", "permission_denied", "not_detected":
		return result, nil
	default:
		return result, errors.New("只读助手报告状态无效")
	}
}

func collectHelper(ctx context.Context, server serverRecord, input hosthelper.Request, archive ...func(hosthelper.Report) error) (string, error) {
	if !server.HelperInstalled() {
		return "", errors.New("此服务器尚未部署只读助手")
	}
	if err := server.validate(); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	var report hosthelper.Report
	input.IncludeEvidence = input.Kind == "auth_query" && len(archive) == 1 && archive[0] != nil
	err := withCredentialSSH(ctx, server, func(client *ssh.Client) error {
		var err error
		report, err = fetchHelperReport(client, server.helperFilename(), server.helperHash, input)
		return err
	})
	if err != nil {
		return "", err
	}
	if len(report.Evidence) != 0 {
		if err := archive[0](report); err != nil {
			return "", errors.New("未能加密保存日志副本")
		}
		report.Evidence = nil
	}
	encoded, err := json.Marshal(report)
	return string(encoded), err
}

func discoverHelper(client *ssh.Client) (arch, home string, uid uint32, err error) {
	var output helperOutput
	if err = runSSHSession(client, helperDiscovery, nil, &output, io.Discard); err != nil {
		return "", "", 0, errors.New("无法获取远端 Linux 架构和 SSH 账户目录")
	}
	lines := strings.Split(strings.TrimSuffix(output.buffer.String(), "\n"), "\n")
	if len(lines) != 3 || !path.IsAbs(lines[2]) || path.Clean(lines[2]) != lines[2] || lines[2] == "/" || strings.ContainsAny(lines[2], "\x00\r\t") {
		return "", "", 0, errors.New("远端未提供有效的 SSH 账户目录")
	}
	switch lines[0] {
	case "Linux x86_64":
		arch = "amd64"
	case "Linux aarch64", "Linux arm64":
		arch = "arm64"
	default:
		return "", "", 0, errors.New("只读助手仅支持 Linux x86_64 或 ARM64")
	}
	identity, parseErr := strconv.ParseUint(lines[1], 10, 32)
	if parseErr != nil || identity == 0 {
		return "", "", 0, errors.New("请用非 root SSH 账户部署只读助手")
	}
	return arch, lines[2], uint32(identity), nil
}

func uploadHelper(client *ssh.Client, home string, uid uint32, filename string, binary []byte) (string, error) {
	transfer, err := sftp.NewClient(client)
	if err != nil {
		return "", errors.New("远端 SSH 未提供可用的 SFTP 子系统")
	}
	defer transfer.Close()
	directory := path.Join(home, helperDir)
	info, err := transfer.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		if err := transfer.Mkdir(directory); err != nil {
			return "", errors.New("无法在 SSH 账户目录创建助手目录")
		}
		if err := transfer.Chmod(directory, 0700); err != nil {
			return "", errors.New("无法限制助手目录权限")
		}
		info, err = transfer.Lstat(directory)
	}
	if err != nil || !privateHelperDirectory(info, uid) {
		return "", errors.New("助手目录必须是当前 SSH 账户私有的 0700 目录，不能是符号链接")
	}
	identifier, err := randomID()
	if err != nil {
		return "", err
	}
	temp := ".upload-" + identifier
	target := path.Join(directory, temp)
	file, err := transfer.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return "", errors.New("无法创建助手临时文件")
	}
	defer transfer.Remove(target)
	_, writeErr := io.Copy(file, bytes.NewReader(binary))
	if writeErr == nil {
		writeErr = file.Chmod(0700)
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return "", errors.New("只读助手上传未完成")
	}
	hash := sha256.Sum256(binary)
	digest := hex.EncodeToString(hash[:])
	report, err := fetchHelperReport(client, temp, digest, hosthelper.Request{Kind: "probe"})
	if err != nil || report.Status != "ok" {
		return "", errors.New("只读助手未通过上传校验或启动测试；请检查架构、sha256sum 和账户目录执行权限")
	}
	if err := transfer.PosixRename(target, path.Join(directory, filename)); err != nil {
		return "", errors.New("SFTP 无法原子发布助手，请检查 OpenSSH SFTP 扩展及目录权限")
	}
	return digest, nil
}

func privateHelperDirectory(info os.FileInfo, uid uint32) bool {
	stat, ok := info.Sys().(*sftp.FileStat)
	return ok && info.IsDir() && info.Mode().Perm() == 0700 && stat.UID == uid
}

func deployHelper(ctx context.Context, server serverRecord) (string, error) {
	if err := server.validate(); err != nil {
		return "", err
	}
	if !validHostFingerprint(server.HostFingerprint) || !serverIDPattern.MatchString(server.ID) || server.AuthMethod == "" {
		return "", errors.New("请先登记已核对的 SSH 主机指纹和密码或私钥登录方式")
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var digest string
	err := withCredentialSSH(ctx, server, func(client *ssh.Client) error {
		arch, home, uid, err := discoverHelper(client)
		if err != nil {
			return err
		}
		binary, err := helperBinaries.ReadFile("helperbin/veilbridge-helper-linux-" + arch)
		if err != nil {
			return errors.New("本机程序未随附对应架构的只读助手，请使用完整构建")
		}
		digest, err = uploadHelper(client, home, uid, server.helperFilename(), binary)
		return err
	})
	return digest, err
}

func deployHelperHandler(config *configStore, serverID string, writer http.ResponseWriter, request *http.Request) {
	var input struct{}
	if decodeAPIJSON(writer, request, &input) != nil {
		http.Error(writer, "助手部署请求无效", http.StatusBadRequest)
		return
	}
	if _, busy := helperDeployments.LoadOrStore(serverID, struct{}{}); busy {
		http.Error(writer, "该服务器正在部署助手", http.StatusConflict)
		return
	}
	defer helperDeployments.Delete(serverID)
	settings, err := config.load()
	if err != nil {
		http.Error(writer, "无法读取服务器配置", http.StatusInternalServerError)
		return
	}
	server, exists := settings.server(serverID)
	if !exists {
		http.NotFound(writer, request)
		return
	}
	digest, err := deployHelper(request.Context(), server)
	if err != nil {
		http.Error(writer, err.Error(), http.StatusBadGateway)
		return
	}
	err = config.change(func(settings *localConfig) error {
		for index := range settings.Servers {
			current := &settings.Servers[index]
			if current.ID == server.ID && current.Address == server.Address && current.Port == server.Port && current.User == server.User && current.HostFingerprint == server.HostFingerprint && current.credential.secret == server.credential.secret {
				current.helperHash = digest
				return nil
			}
		}
		return os.ErrNotExist
	})
	if err != nil {
		http.Error(writer, "助手已上传，但未能保存部署状态，请重新部署", http.StatusConflict)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}
