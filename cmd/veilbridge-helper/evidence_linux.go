package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode"

	"golang.org/x/sys/unix"
	"openstudy/internal/hosthelper"
)

const maxAuthEvidence = hosthelper.MaxEvidence
const inotifyInitAMD64 = 253

type authEvidenceManifest struct {
	CollectedAt time.Time `json:"collected_at"`
	Source      string    `json:"source"`
	Files       []string  `json:"files,omitempty"`
	Omitted     []string  `json:"omitted,omitempty"`
	Window      string    `json:"window"`
	Truncated   bool      `json:"truncated"`
	Records     int       `json:"records"`
	Note        string    `json:"note"`
}

type authQueryReport struct {
	Manifest  authEvidenceManifest `json:"manifest"`
	ExitCode  int                  `json:"exit_code"`
	Output    string               `json:"output"`
	Truncated bool                 `json:"output_truncated"`
}

func authEvidenceQuery(ctx context.Context, request hosthelper.Request) (any, string, bool, []byte) {
	evidence, manifest, status := collectAuthEvidence(ctx)
	if status != "ok" {
		return map[string]any{"manifest": manifest}, status, true, nil
	}
	fields := authEvidenceFields(evidence)
	manifest.Records = bytes.Count(fields, []byte("\n"))
	output, code, truncated, err := executeEvidenceQuery(ctx, fields, manifest, request.Script)
	if !request.IncludeEvidence {
		evidence = nil
	}
	if err != nil {
		return map[string]any{"manifest": manifest, "reason": err.Error()}, "unavailable", true, evidence
	}
	return authQueryReport{Manifest: manifest, ExitCode: code, Output: output, Truncated: truncated}, "ok", manifest.Truncated || len(manifest.Omitted) != 0 || truncated || code != 0, evidence
}

func collectAuthEvidence(ctx context.Context) ([]byte, authEvidenceManifest, string) {
	return collectAuthEvidenceFrom(ctx, []string{"/var/log/auth.log", "/var/log/secure"}, "/usr/bin/journalctl")
}

func collectAuthEvidenceFrom(ctx context.Context, roots []string, journal string) ([]byte, authEvidenceManifest, string) {
	manifest := authEvidenceManifest{CollectedAt: time.Now().UTC(), Window: "按最近 7 天修改过的文件采样；记录可能早于此范围", Note: "仅统计可识别的 SSH 成功和失败登录记录；未完整覆盖登录事件。账户为本次查询内的代号。"}
	var evidence bytes.Buffer
	permissionDenied := false
	for _, root := range roots {
		paths, _ := filepath.Glob(root + "*")
		type candidate struct {
			name string
			info os.FileInfo
		}
		var candidates []candidate
		for _, name := range paths {
			if !authLogName(root, name) {
				continue
			}
			info, err := os.Lstat(name)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				permissionDenied = permissionDenied || errors.Is(err, os.ErrPermission)
				manifest.Omitted = append(manifest.Omitted, name)
			}
			if err == nil && info.Mode().IsRegular() && time.Since(info.ModTime()) <= 7*24*time.Hour {
				candidates = append(candidates, candidate{name, info})
			}
		}
		sort.Slice(candidates, func(left, right int) bool {
			return candidates[left].info.ModTime().After(candidates[right].info.ModTime())
		})
		for index, entry := range candidates {
			if ctx.Err() != nil || evidence.Len() >= maxAuthEvidence {
				manifest.Truncated = true
				break
			}
			if index == 16 {
				manifest.Truncated = true
				break
			}
			name, info := entry.name, entry.info
			if evidence.Len() >= maxAuthEvidence-1 {
				manifest.Truncated = true
				break
			}
			fd, err := unix.Open(name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if err != nil {
				permissionDenied = permissionDenied || errors.Is(err, os.ErrPermission)
				manifest.Omitted = append(manifest.Omitted, name)
				continue
			}
			file := os.NewFile(uintptr(fd), name)
			opened, err := file.Stat()
			if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
				_ = file.Close()
				manifest.Omitted = append(manifest.Omitted, name)
				continue
			}
			var reader io.Reader = file
			var compressed *gzip.Reader
			if strings.HasSuffix(name, ".gz") {
				compressed, err = gzip.NewReader(file)
				if err != nil {
					_ = file.Close()
					manifest.Omitted = append(manifest.Omitted, name)
					continue
				}
				reader = compressed
			}
			remaining := maxAuthEvidence - evidence.Len() - 1
			var data []byte
			var readErr error
			if compressed == nil && opened.Size() > int64(remaining) {
				manifest.Truncated = true
				_, readErr = file.Seek(opened.Size()-int64(remaining), io.SeekStart)
			}
			if readErr == nil {
				data, readErr = io.ReadAll(io.LimitReader(reader, int64(remaining+1)))
			}
			if compressed != nil {
				_ = compressed.Close()
			}
			_ = file.Close()
			if readErr != nil {
				manifest.Omitted = append(manifest.Omitted, name)
				continue
			}
			if len(data) > remaining {
				data = data[:remaining]
				manifest.Truncated = true
			}
			if compressed == nil && opened.Size() > int64(remaining) {
				_, data, _ = bytes.Cut(data, []byte{'\n'})
			}
			_, _ = evidence.Write(data)
			if len(data) != 0 && data[len(data)-1] != '\n' {
				_ = evidence.WriteByte('\n')
			}
			manifest.Files = append(manifest.Files, name)
		}
	}
	if len(manifest.Files) != 0 {
		manifest.Source = "auth.log/secure"
		return evidence.Bytes(), manifest, "ok"
	}
	manifest.Source = "journalctl"
	manifest.Window = "最近 7 天；仅限 journald 可见且保留的内容"
	command := exec.CommandContext(ctx, journal, "--no-pager", "--since", "7 days ago", "--lines=10000", "--output=short-iso", "-u", "ssh.service", "-u", "sshd.service", "-u", "sshd@*.service")
	command.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin", "SYSTEMD_COLORS=0"}
	command.WaitDelay = time.Second
	var output evidenceOutput
	var stderr boundedOutput
	command.Stdout, command.Stderr = &output, &stderr
	err := command.Run()
	diagnostic := strings.ToLower(stderr.buffer.String())
	if strings.Contains(diagnostic, "permission denied") || strings.Contains(diagnostic, "insufficient permissions") || strings.Contains(diagnostic, "not seeing messages from other users") || (permissionDenied && output.buffer.Len() == 0) {
		return nil, manifest, "permission_denied"
	}
	if errors.Is(err, os.ErrNotExist) && len(manifest.Omitted) == 0 {
		return nil, manifest, "not_detected"
	}
	if (err != nil && !output.truncated) || output.buffer.Len() == 0 || bytes.Equal(bytes.TrimSpace(output.buffer.Bytes()), []byte("-- No entries --")) {
		return nil, manifest, "unavailable"
	}
	manifest.Truncated = output.truncated || bytes.Count(output.buffer.Bytes(), []byte{'\n'}) >= 10000
	return output.buffer.Bytes(), manifest, "ok"
}

func authLogName(root, name string) bool {
	if name == root {
		return true
	}
	if !strings.HasPrefix(name, root) {
		return false
	}
	suffix := strings.TrimSuffix(strings.TrimPrefix(name, root), ".gz")
	if len(suffix) < 2 || (suffix[0] != '.' && suffix[0] != '-') {
		return false
	}
	for _, char := range suffix[1:] {
		if (char < '0' || char > '9') && char != '-' {
			return false
		}
	}
	return true
}

var authLinePattern = regexp.MustCompile(`\bsshd(?:-session|-auth)?\[[0-9]{1,12}\]: (Accepted|Failed) (password|publickey|keyboard-interactive(?:/pam)?|gssapi-with-mic|hostbased|none) for (?:invalid user )?([^\r\n]*?) from ([[:xdigit:].:]+) port [0-9]{1,5}(?: |$)`)
var authTimestamp = regexp.MustCompile(`^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.+Z-]{8,32}|[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}) `)

func authEvidenceFields(evidence []byte) []byte {
	var result bytes.Buffer
	salt := sha256.Sum256(evidence)
	for len(evidence) != 0 {
		line, rest, _ := bytes.Cut(evidence, []byte{'\n'})
		evidence = rest
		match := authLinePattern.FindSubmatch(line)
		if match == nil {
			continue
		}
		address, err := netip.ParseAddr(string(match[4]))
		if err != nil {
			continue
		}
		timestamp := strings.TrimSpace(string(authTimestamp.Find(line)))
		if timestamp == "" {
			timestamp = "unknown"
		}
		timestamp = strings.ReplaceAll(timestamp, " ", "_")
		hash := sha256.New()
		_, _ = hash.Write(salt[:])
		_, _ = hash.Write(match[3])
		alias := hex.EncodeToString(hash.Sum(nil)[:6])
		fmt.Fprintf(&result, "%s\t%s\t%s\tssh-user-%s\t%s\n", timestamp, match[1], match[2], alias, address)
	}
	return result.Bytes()
}

type evidenceOutput struct {
	buffer    bytes.Buffer
	truncated bool
}

func (output *evidenceOutput) Write(data []byte) (int, error) {
	remaining := maxAuthEvidence - output.buffer.Len()
	if len(data) > remaining {
		_, _ = output.buffer.Write(data[:remaining])
		output.truncated = true
		return 0, errors.New("evidence limit")
	}
	return output.buffer.Write(data)
}

func executable(name string) (string, error) {
	for _, directory := range []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"} {
		candidate := filepath.Join(directory, name)
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode()&0111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("缺少 %s，请安装后重试", name)
}

func executeEvidenceQuery(parent context.Context, evidence []byte, manifest authEvidenceManifest, script string) (string, int, bool, error) {
	bwrap, err := executable("bwrap")
	if err != nil {
		return "", 0, false, err
	}
	return runEvidenceSandbox(parent, bwrap, evidence, manifest, script)
}

func runEvidenceSandbox(parent context.Context, bwrap string, evidence []byte, manifest authEvidenceManifest, script string) (string, int, bool, error) {
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		return "", 0, false, errors.New("无法创建证据清单")
	}
	files := make([]*os.File, 0, 2)
	defer func() {
		for _, file := range files {
			_ = file.Close()
		}
	}()
	for index, data := range [][]byte{evidence, manifestJSON} {
		file, err := queryData(fmt.Sprintf("veilbridge-evidence-%d", index), data)
		if err != nil {
			return "", 0, false, errors.New("内存证据不可用；未退回普通 SSH")
		}
		files = append(files, file)
	}
	args := []string{"--setenv", "TMPDIR", "/tmp", "--setenv", "HOME", "/tmp",
		"--ro-bind", "/usr/bin", "/usr/bin", "--ro-bind", "/usr/lib", "/usr/lib", "--ro-bind-try", "/usr/lib64", "/usr/lib64",
		"--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
		"--dir", "/evidence", "--ro-bind-data", "4", "/evidence/ssh_auth.tsv", "--ro-bind-data", "5", "/evidence/manifest.json",
		"--dev", "/dev", "--size", "8388608", "--tmpfs", "/tmp", "--remount-ro", "/", "--chdir", "/evidence"}
	return runQuerySandbox(parent, bwrap, 12*time.Second, script, args, queryShellArgs("5"), files...)
}

func queryData(name string, data []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return nil, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func queryShellArgs(cpuSeconds string) []string {
	const startup = `ulimit -c 0 -f 8192 -t "$1" -v 262144 -n 64 -u 256 || exit; printf 'VEILBRIDGE_QUERY_READY_%s\n' "$2"; exec /bin/bash --noprofile --norc -o pipefail -s`
	return []string{"/bin/bash", "--noprofile", "--norc", "-c", startup, "veilbridge-query", cpuSeconds}
}

func runQuerySandbox(parent context.Context, bwrap string, timeout time.Duration, script string, mounts, program []string, files ...*os.File) (string, int, bool, error) {
	filter, err := seccompFilter()
	if err != nil {
		return "", 0, false, errors.New("无法创建隔离策略")
	}
	policy, err := queryData("veilbridge-seccomp", filter)
	if err != nil {
		return "", 0, false, errors.New("无法加载隔离策略")
	}
	defer policy.Close()
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	args := []string{"--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
		"--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "LC_ALL", "C"}
	args = append(args, mounts...)
	args = append(args, "--seccomp", "3", "--")
	args = append(args, program...)
	nonce := rand.Text()
	args = append(args, nonce)
	command := exec.CommandContext(ctx, bwrap, args...)
	command.WaitDelay = time.Second
	command.ExtraFiles = append([]*os.File{policy}, files...)
	command.Stdin = strings.NewReader(script + "\n")
	command.Env = []string{"PATH=/usr/bin:/usr/sbin:/bin:/sbin", "LC_ALL=C"}
	var output boundedOutput
	command.Stdout, command.Stderr = &output, &output
	err = command.Run()
	if ctx.Err() != nil {
		return "", 0, output.truncated, errors.New("隔离查询超时；未退回普通 SSH")
	}
	code := 0
	endedEarly := false
	if err != nil {
		var exit *exec.ExitError
		switch {
		case errors.As(err, &exit):
			code = exit.ExitCode()
		case output.truncated, errors.Is(err, exec.ErrWaitDelay):
			endedEarly = true
		default:
			return "", 0, output.truncated, errors.New("无法启动 Bubblewrap；未退回普通 SSH")
		}
	}
	result, started := strings.CutPrefix(output.buffer.String(), "VEILBRIDGE_QUERY_READY_"+nonce+"\n")
	if !started {
		return "", 0, false, errors.New("未通过隔离启动检查，请检查 Bubblewrap 版本、用户命名空间和系统策略")
	}
	return strings.TrimSpace(strings.Map(func(char rune) rune {
		if char == '\n' || char == '\t' || !unicode.IsControl(char) {
			return char
		}
		return -1
	}, result)), code, output.truncated || endedEarly, nil
}

func seccompFilter() ([]byte, error) {
	var architecture uint32
	switch runtime.GOARCH {
	case "amd64":
		architecture = unix.AUDIT_ARCH_X86_64
	case "arm64":
		architecture = unix.AUDIT_ARCH_AARCH64
	default:
		return nil, errors.New("unsupported architecture")
	}
	filters := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, K: architecture},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
	}
	blocked := []uint32{unix.SYS_SOCKET, unix.SYS_SOCKETPAIR, unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
		unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN, unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV,
		unix.SYS_FLOCK, unix.SYS_IOCTL,
		unix.SYS_FANOTIFY_INIT, unix.SYS_FANOTIFY_MARK, unix.SYS_INOTIFY_INIT1,
		unix.SYS_INOTIFY_ADD_WATCH, unix.SYS_INOTIFY_RM_WATCH,
		unix.SYS_PIDFD_GETFD, unix.SYS_USERFAULTFD, unix.SYS_ADD_KEY, unix.SYS_KEYCTL, unix.SYS_REQUEST_KEY, unix.SYS_MOUNT,
		unix.SYS_UMOUNT2, unix.SYS_FSOPEN, unix.SYS_FSCONFIG, unix.SYS_FSMOUNT, unix.SYS_FSPICK, unix.SYS_OPEN_TREE,
		unix.SYS_MOVE_MOUNT, unix.SYS_MOUNT_SETATTR, unix.SYS_OPEN_TREE_ATTR, unix.SYS_UNSHARE, unix.SYS_SETNS}
	if runtime.GOARCH == "amd64" {
		blocked = append(blocked, inotifyInitAMD64)
		filters = append(filters, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, Jf: 1, K: 0x40000000}, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS})
	}
	for _, syscall := range blocked {
		filters = append(filters, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: syscall}, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)})
	}
	filters = append(filters,
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 9, K: unix.SYS_FCNTL},
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 24})
	for _, operation := range []uint32{unix.F_SETLK, unix.F_SETLKW, unix.F_OFD_SETLK, unix.F_OFD_SETLKW} {
		filters = append(filters, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: operation}, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)})
	}
	filters = append(filters, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW})
	var result bytes.Buffer
	if err := binary.Write(&result, binary.LittleEndian, filters); err != nil {
		return nil, err
	}
	return result.Bytes(), nil
}
