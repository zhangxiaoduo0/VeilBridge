package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

var sudoLogPrefix = regexp.MustCompile(`\bsudo(?:\[[0-9]+\])?: `)
var sudoCommandField = regexp.MustCompile(`(?:^|;)\s*COMMAND=(?:[^\s]*/)?docker (?:ps|exec)(?:\s|$)`)

func diskAuthActivity(directory string) diskResult {
	logDirectory, err := os.Open(directory)
	if err != nil {
		return diskPathError(err)
	}
	defer logDirectory.Close()
	var files []string
	var oldest, newest time.Time
	var allocated, logical uint64
	var permission, limited bool
	var samples []map[string]any
	identities := make(map[deletedIdentity]bool)
	entries, err := logDirectory.Readdirnames(4096)
	limited = (err != nil && err != io.EOF) || len(entries) == 4096
	for _, entry := range entries {
		if !authLogName("auth.log", entry) && !authLogName("secure", entry) {
			continue
		}
		name := filepath.Join(directory, entry)
		info, err := os.Lstat(name)
		if err != nil {
			permission = permission || errors.Is(err, os.ErrPermission)
			limited = true
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		stat := info.Sys().(*syscall.Stat_t)
		identity := deletedIdentity{device: stat.Dev, inode: stat.Ino}
		if !identities[identity] {
			identities[identity] = true
			allocated += uint64(stat.Blocks) * 512
			logical += uint64(info.Size())
		}
		modified := info.ModTime().UTC()
		if oldest.IsZero() || modified.Before(oldest) {
			oldest = modified
		}
		if newest.IsZero() || modified.After(newest) {
			newest = modified
		}
		if len(files) < 32 {
			files = append(files, name)
		} else {
			limited = true
		}
		if entry == "auth.log" || entry == "secure" {
			sample, err := diskAuthSample(name)
			if err != nil {
				permission = permission || errors.Is(err, os.ErrPermission)
				limited = true
			} else {
				samples = append(samples, sample)
			}
		}
	}
	if len(files) == 0 {
		if permission {
			return diskError("permission_denied", "当前账户无权读取认证日志元数据")
		}
		if limited {
			return diskError("unavailable", "未完成认证日志目录检查")
		}
		return diskError("not_detected", "未发现 auth.log 或 secure 文件")
	}
	result := diskOK(map[string]any{"files": files, "total_logical_bytes": logical, "total_allocated_bytes": allocated,
		"oldest_modified_at": oldest.Format(time.RFC3339), "newest_modified_at": newest.Format(time.RFC3339), "active_log_tail_samples": samples,
		"coverage": "大小覆盖扫描命中的标准轮转文件；计数仅来自当前未压缩日志的尾部采样，不是全量，不可直接换算日增速。不会发送日志正文。"})
	result.partial, result.permission = limited, permission
	if permission {
		result.data["reason"] = "至少一份日志不可读；无法用元数据推断增长原因"
	}
	return result
}

func diskAuthSample(name string) (map[string]any, error) {
	const limit = 1 << 20
	file, info, err := openDiskFile(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	start := max(int64(0), info.Size()-limit)
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, info.Size()-start))
	if err != nil {
		return nil, err
	}
	if start != 0 {
		_, data, _ = bytes.Cut(data, []byte{'\n'})
	}
	var lines, sudo, docker, accepted, failed int
	var first, last string
	for remaining := data; len(remaining) != 0; {
		line, rest, complete := bytes.Cut(remaining, []byte{'\n'})
		if !complete {
			break
		}
		remaining = rest
		lines++
		if stamp := strings.TrimSpace(string(authTimestamp.Find(line))); stamp != "" {
			if first == "" {
				first = stamp
			}
			last = stamp
		}
		if index := sudoLogPrefix.FindIndex(line); index != nil {
			sudo++
			if sudoCommandField.Match(line[index[1]:]) {
				docker++
			}
		}
		if match := authLinePattern.FindSubmatch(line); len(match) > 1 {
			if bytes.Equal(match[1], []byte("Failed")) {
				failed++
			} else {
				accepted++
			}
		}
	}
	return map[string]any{"path": name, "sample_lines": lines, "sample_bytes": len(data), "tail_only": start > 0,
		"first_sample_timestamp": first, "last_sample_timestamp": last, "sudo_lines": sudo, "sudo_docker_ps_or_exec_lines": docker,
		"ssh_failed_lines": failed, "ssh_accepted_lines": accepted}, nil
}
