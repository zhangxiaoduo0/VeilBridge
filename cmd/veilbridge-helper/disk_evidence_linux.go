package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"mvdan.cc/sh/v3/syntax"

	"openstudy/internal/hosthelper"
)

const diskRowLimit = 16

type diskResult struct {
	data       map[string]any
	status     string
	partial    bool
	permission bool
}

func diskOK(data map[string]any) diskResult { return diskResult{data: data, status: "ok"} }

func diskError(status, reason string) diskResult {
	return diskResult{data: map[string]any{"reason": reason}, status: status, partial: true, permission: status == "permission_denied"}
}

func diskEvidence(ctx context.Context, request hosthelper.Request) (any, string, bool) {
	result := inspectDisk(ctx, *request.Disk)
	result.data["action"] = request.Disk.Action
	result.data["read_scope"] = "ssh_account"
	if result.permission {
		result.data["permission_limited"] = true
	}
	return result.data, result.status, result.partial
}

func inspectDisk(ctx context.Context, query hosthelper.DiskQuery) diskResult {
	if query.Action == "process_tree" {
		return diskProcessTree(ctx, query.PID)
	}
	if query.Action == "log_activity" {
		return diskAuthActivity("/var/log")
	}
	resolved, err := filepath.EvalSymlinks(query.Path)
	if err != nil {
		return diskPathError(err)
	}
	if resolved != query.Path || !hosthelper.DiskPathAllowed(resolved) {
		return diskError("unavailable", "请查询实际路径；不跟随符号链接")
	}
	switch query.Action {
	case "filesystem":
		return diskFilesystem(ctx, resolved)
	case "usage":
		return diskDirectoryUsage(ctx, resolved)
	case "files":
		return diskFiles(ctx, query)
	case "open_deleted":
		var metadata unix.Stat_t
		if err := unix.Stat(resolved, &metadata); err != nil {
			return diskPathError(err)
		}
		device := uint64(metadata.Dev)
		result := diskOpenDeleted(ctx, &device)
		result.data["filesystem_path"] = resolved
		return result
	case "script_indicators":
		return diskScriptIndicators(resolved)
	case "references":
		return diskReferences(ctx, resolved)
	}
	return diskError("unavailable", "未知磁盘查询")
}

func diskPathError(err error) diskResult {
	switch {
	case errors.Is(err, os.ErrPermission):
		return diskError("permission_denied", "当前账户无权读取目标路径")
	case errors.Is(err, os.ErrNotExist):
		return diskError("not_detected", "路径不存在或已变更")
	default:
		return diskError("unavailable", "无法读取目标路径")
	}
}

func diskRecords(ctx context.Context, name string, args []string, separator byte, consume func(string)) (string, error) {
	binary, err := executable(name)
	if err != nil {
		return "", err
	}
	command := exec.CommandContext(ctx, binary, args...)
	command.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	command.WaitDelay = time.Second
	stdout, err := command.StdoutPipe()
	if err != nil {
		return "", err
	}
	var diagnostic boundedOutput
	command.Stderr = &diagnostic
	if err := command.Start(); err != nil {
		return "", err
	}
	reader := bufio.NewReader(stdout)
	for {
		row, err := reader.ReadString(separator)
		if err != nil {
			waitErr := command.Wait()
			if waitErr == nil && err != io.EOF {
				waitErr = err
			}
			return diagnostic.buffer.String(), waitErr
		}
		consume(row[:len(row)-1])
	}
}

func (result *diskResult) commandStatus(ctx context.Context, diagnostic string, err error, hasData bool) {
	if err == nil {
		return
	}
	result.partial = true
	result.permission = strings.Contains(diagnostic, "Permission denied") || strings.Contains(diagnostic, "Operation not permitted") || errors.Is(err, os.ErrPermission)
	if !hasData {
		result.status = "unavailable"
		if result.permission {
			result.status = "permission_denied"
		}
	}
	switch {
	case ctx.Err() != nil:
		result.data["reason"] = "扫描超时；已返回的目录和文件不是完整清单，可分目录继续"
	case result.permission:
		result.data["reason"] = "部分路径不可读；未读数据不能计为零"
	default:
		result.data["reason"] = "查询工具未完整结束或未安装"
	}
}

func diskFilesystem(ctx context.Context, name string) diskResult {
	var filesystem unix.Statfs_t
	var metadata unix.Stat_t
	if err := unix.Stat(name, &metadata); err != nil {
		return diskPathError(err)
	}
	if err := unix.Statfs(name, &filesystem); err != nil {
		return diskPathError(err)
	}
	blockSize := uint64(filesystem.Frsize)
	if blockSize == 0 {
		blockSize = uint64(filesystem.Bsize)
	}
	result := diskOK(map[string]any{"path": name, "device": metadata.Dev,
		"total_bytes": filesystem.Blocks * blockSize, "used_bytes": (filesystem.Blocks - filesystem.Bfree) * blockSize,
		"available_bytes": filesystem.Bavail * blockSize, "free_bytes_including_reserved": filesystem.Bfree * blockSize,
		"inode_total": filesystem.Files, "inode_free": filesystem.Ffree})
	if mount, status, _ := readHostCommand(ctx, "findmnt", "-n", "-o", "SOURCE,TARGET,FSTYPE", "--target", name); status == "ok" {
		result.data["mount_source_target_type"] = mount
	}
	if directory, err := os.Open(name); err == nil {
		defer directory.Close()
		entries, readErr := directory.Readdir(100)
		var paths []string
		for _, entry := range entries {
			child := filepath.Join(name, entry.Name())
			if stat, ok := entry.Sys().(*syscall.Stat_t); ok && entry.IsDir() && stat.Dev == metadata.Dev && hosthelper.DiskPathAllowed(child) {
				paths = append(paths, child)
			}
		}
		sort.Strings(paths)
		result.data["same_device_child_directories"] = paths
		if (readErr != nil && readErr != io.EOF) || len(entries) == 100 {
			result.data["child_listing_partial"] = true
			result.partial = true
		}
	} else if errors.Is(err, os.ErrPermission) {
		result.data["child_listing_partial"] = true
		result.partial, result.permission = true, true
	}
	return result
}

type diskRow struct {
	Path  string `json:"path"`
	Bytes uint64 `json:"allocated_bytes"`
	Size  uint64 `json:"logical_bytes,omitempty"`
	MTime string `json:"modified_at,omitempty"`
}

func topDiskRows(rows []diskRow, row diskRow) []diskRow {
	if len(rows) == diskRowLimit && rows[len(rows)-1].Bytes >= row.Bytes {
		return rows
	}
	rows = append(rows, row)
	sort.Slice(rows, func(left, right int) bool { return rows[left].Bytes > rows[right].Bytes })
	return rows[:min(len(rows), diskRowLimit)]
}

func diskDirectoryUsage(ctx context.Context, name string) diskResult {
	ctx, cancel := context.WithTimeout(ctx, 24*time.Second)
	defer cancel()
	var rows []diskRow
	var total *uint64
	var counted, childBytes uint64
	diagnostic, err := diskRecords(ctx, "du", []string{"-x", "-B1", "--max-depth=1", "--null", "--", name}, 0, func(record string) {
		value, child, found := strings.Cut(record, "\t")
		amount, parseErr := strconv.ParseUint(value, 10, 64)
		if !found || parseErr != nil {
			return
		}
		if child == name {
			total = &amount
		} else if hosthelper.DiskPathAllowed(child) {
			counted++
			childBytes += amount
			rows = topDiskRows(rows, diskRow{Path: child, Bytes: amount})
		}
	})
	result := diskOK(map[string]any{"path": name, "directory_total_bytes": total, "largest_children": rows,
		"children_seen": counted, "children_omitted_from_top": counted - uint64(len(rows)), "child_directory_bytes": childBytes,
		"same_filesystem_only": true})
	result.commandStatus(ctx, diagnostic, err, total != nil || len(rows) > 0)
	return result
}

func diskFiles(ctx context.Context, query hosthelper.DiskQuery) diskResult {
	ctx, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	args := []string{"-P", query.Path, "-xdev", "-type", "f"}
	if query.OlderDays > 0 {
		args = append(args, "-mmin", "+"+strconv.Itoa(query.OlderDays*1440-1))
	}
	args = append(args, "-printf", `%D\t%i\t%n\t%b\t%s\t%T@\t%p\000`)
	var rows []diskRow
	var count, total, linkedBytes uint64
	var oldest, newest time.Time
	hardLinks := make(map[string]bool)
	suppressed := false
	diagnostic, err := diskRecords(ctx, "find", args, 0, func(record string) {
		fields := strings.SplitN(record, "\t", 7)
		if len(fields) != 7 {
			return
		}
		blocks, blockErr := strconv.ParseUint(fields[3], 10, 64)
		size, sizeErr := strconv.ParseUint(fields[4], 10, 64)
		if blockErr != nil || sizeErr != nil || blocks*512 < uint64(query.MinMiB)<<20 {
			return
		}
		amount := blocks * 512
		if fields[2] != "1" {
			key := fields[0] + ":" + fields[1]
			if hardLinks[key] {
				return
			}
			if len(hardLinks) >= 65536 {
				suppressed = true
				return
			}
			hardLinks[key] = true
			linkedBytes += amount
		}
		count++
		total += amount
		seconds, _, _ := strings.Cut(fields[5], ".")
		stamp, stampErr := strconv.ParseInt(seconds, 10, 64)
		var modified string
		if stampErr == nil {
			timestamp := time.Unix(stamp, 0).UTC()
			modified = timestamp.Format(time.RFC3339)
			if oldest.IsZero() || timestamp.Before(oldest) {
				oldest = timestamp
			}
			if newest.IsZero() || timestamp.After(newest) {
				newest = timestamp
			}
		}
		if hosthelper.DiskPathAllowed(fields[6]) {
			rows = topDiskRows(rows, diskRow{Path: fields[6], Bytes: amount, Size: size, MTime: modified})
		}
	})
	result := diskOK(map[string]any{"path": query.Path, "older_days": query.OlderDays, "min_allocated_mib": query.MinMiB,
		"unique_matching_files": count, "matching_allocated_bytes": total, "multiply_linked_allocated_bytes": linkedBytes, "largest_files": rows,
		"files_omitted_from_top": count - uint64(len(rows)), "same_filesystem_only": true})
	if !oldest.IsZero() {
		result.data["oldest_matching_modified_at"] = oldest.Format(time.RFC3339)
		result.data["newest_matching_modified_at"] = newest.Format(time.RFC3339)
	}
	result.commandStatus(ctx, diagnostic, err, count > 0)
	if suppressed {
		result.partial = true
		result.data["hard_link_limit_reached"] = true
	}
	return result
}

func diskProcessTree(ctx context.Context, pid int32) diskResult {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	type processRow struct {
		PID     int32  `json:"pid"`
		Parent  int32  `json:"ppid"`
		Elapsed int64  `json:"elapsed_seconds"`
		Command string `json:"comm"`
		Script  string `json:"script_argument_path,omitempty"`
	}
	tree := make(map[int32]processRow)
	limited := false
	diagnostic, err := diskRecords(ctx, "ps", []string{"-e", "-o", "pid=,ppid=,etimes=,comm=", "--sort=pid"}, '\n', func(record string) {
		if len(tree) >= 65536 {
			limited = true
			return
		}
		fields := strings.Fields(record)
		if len(fields) < 4 {
			return
		}
		current, parseErr := strconv.ParseInt(fields[0], 10, 32)
		parent, parentErr := strconv.ParseInt(fields[1], 10, 32)
		elapsed, elapsedErr := strconv.ParseInt(fields[2], 10, 64)
		if parseErr != nil || parentErr != nil || elapsedErr != nil {
			return
		}
		tree[int32(current)] = processRow{PID: int32(current), Parent: int32(parent), Elapsed: elapsed, Command: fields[3]}
	})
	var chain, children []processRow
	seen := make(map[int32]bool)
	for current := pid; current > 0 && len(chain) < diskRowLimit && !seen[current]; {
		process, exists := tree[current]
		if !exists {
			break
		}
		seen[current] = true
		process.Script = processScriptPath(process.PID, process.Command)
		chain = append(chain, process)
		current = process.Parent
	}
	var childPIDs []int32
	for _, process := range tree {
		if process.Parent == pid && process.PID != pid {
			childPIDs = append(childPIDs, process.PID)
		}
	}
	sort.Slice(childPIDs, func(left, right int) bool { return childPIDs[left] < childPIDs[right] })
	for _, child := range childPIDs[:min(len(childPIDs), diskRowLimit)] {
		process := tree[child]
		process.Script = processScriptPath(process.PID, process.Command)
		children = append(children, process)
	}
	result := diskOK(map[string]any{"pid": pid, "process_chain_target_first": chain, "direct_children": children,
		"children_omitted_from_top": len(childPIDs) - len(children), "coverage": "仅当前账户可见的进程；不返回命令行参数或环境变量。脚本路径是可读进程指向的候选文件。"})
	result.commandStatus(ctx, diagnostic, err, len(chain) > 0)
	result.partial = result.partial || limited || len(chain) == diskRowLimit || len(childPIDs) > len(children)
	if err == nil && len(chain) == 0 {
		result.status, result.partial = "not_detected", true
		result.data["reason"] = "进程已退出或当前账户不可见"
	}
	return result
}

func processScriptPath(pid int32, command string) string {
	if command != "bash" && command != "sh" && command != "dash" && !strings.HasSuffix(command, ".sh") {
		return ""
	}
	file, err := os.Open("/proc/" + strconv.FormatInt(int64(pid), 10) + "/cmdline")
	if err != nil {
		return ""
	}
	defer file.Close()
	var preview [2048]byte
	count, _ := io.ReadFull(file, preview[:])
	_, arguments, _ := strings.Cut(string(preview[:count]), "\x00")
	name, _, complete := strings.Cut(arguments, "\x00")
	if !complete || !strings.HasSuffix(name, ".sh") || !hosthelper.DiskPathAllowed(name) {
		return ""
	}
	if info, err := os.Lstat(name); err == nil && info.Mode().IsRegular() {
		if resolved, err := filepath.EvalSymlinks(name); err == nil && resolved == name {
			return name
		}
	}
	return ""
}

func diskScriptIndicators(name string) diskResult {
	file, _, err := openDiskFile(name)
	if err != nil {
		return diskPathError(err)
	}
	defer file.Close()
	const limit = 16 << 10
	preview, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return diskPathError(err)
	}
	result := diskOK(map[string]any{"path": name, "preview_bytes": min(len(preview), limit)})
	result.partial = len(preview) > limit
	indicators := make(map[string]any)
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	for statement, parseErr := range parser.StmtsSeq(strings.NewReader(string(preview[:min(len(preview), limit)]))) {
		if parseErr != nil {
			result.partial = true
			break
		}
		var loops []*syntax.WhileClause
		syntax.Walk(statement, func(node syntax.Node) bool {
			switch item := node.(type) {
			case *syntax.WhileClause:
				if !item.Until {
					loops = append(loops, item)
					indicators["while_loop"] = true
				}
			case *syntax.CallExpr:
				for _, loop := range loops {
					if !item.Pos().After(loop.WhilePos) || !loop.DonePos.After(item.Pos()) {
						continue
					}
					if len(item.Args) >= 3 && filepath.Base(item.Args[0].Lit()) == "sudo" && filepath.Base(item.Args[1].Lit()) == "docker" {
						switch item.Args[2].Lit() {
						case "ps":
							indicators["sudo_docker_ps_in_loop"] = true
						case "exec":
							indicators["sudo_docker_exec_in_loop"] = true
						}
					}
					if len(item.Args) == 2 && item.Pos().After(loop.DoPos) && filepath.Base(item.Args[0].Lit()) == "sleep" {
						if seconds, err := strconv.Atoi(item.Args[1].Lit()); err == nil && seconds > 0 {
							previous, exists := indicators["sleep_seconds_in_loop"].(int)
							if !exists || seconds < previous {
								indicators["sleep_seconds_in_loop"] = seconds
							}
						}
					}
					break
				}
			}
			return true
		})
	}
	result.data["indicators"] = indicators
	result.data["coverage"] = "仅返回脚本中的静态特征，不能证明脚本在运行或实际调用频率。"
	return result
}

func diskReferences(ctx context.Context, name string) diskResult {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var locations []string
	var omitted int
	diagnostic, err := diskRecords(ctx, "grep", []string{"-rlFZ", "--devices=skip", "--", name, "/etc"}, 0, func(record string) {
		if hosthelper.DiskPathAllowed(record) && len(locations) < diskRowLimit {
			locations = append(locations, record)
		} else {
			omitted++
		}
	})
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 && diagnostic == "" {
		err = nil
	}
	result := diskOK(map[string]any{"path": name, "referenced_in": locations, "matches_omitted_from_list": omitted,
		"search_scope": "/etc 可读文件及当前 SSH 账户的 crontab，仅匹配完整路径文本，不代表服务实际启用"})
	result.commandStatus(ctx, diagnostic, err, len(locations) > 0)
	crontab, crontabStatus, truncated := readHostCommand(ctx, "crontab", "-l")
	result.data["crontab_read_status"] = crontabStatus
	if crontabStatus == "ok" {
		result.data["crontab_truncated"] = truncated
		result.data["found_in_crontab"] = strings.Contains(crontab, name)
	}
	result.partial = result.partial || truncated || omitted != 0
	return result
}

func openDiskFile(name string) (*os.File, os.FileInfo, error) {
	before, err := os.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, errors.New("not a regular file")
	}
	fd, err := unix.Open(name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		_ = file.Close()
		if err == nil {
			err = errors.New("file changed before opening")
		}
		return nil, nil, err
	}
	return file, info, nil
}
