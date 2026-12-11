package main

import (
	"context"
	"errors"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"openstudy/internal/hosthelper"
)

type deletedIdentity struct{ device, inode uint64 }

type deletedHolder struct {
	PID     int32  `json:"pid"`
	Command string `json:"comm"`
}

type deletedDiskRow struct {
	Path           string          `json:"path,omitempty"`
	Logical        uint64          `json:"logical_bytes"`
	Allocated      *uint64         `json:"allocated_bytes,omitempty"`
	Holders        []deletedHolder `json:"holders"`
	HoldersOmitted bool            `json:"additional_holders_omitted,omitempty"`
}

type deletedFileFields struct {
	id                    deletedIdentity
	fd, kind, links, name string
	logical               uint64
	hasDevice, hasSize    bool
}

type deletedFiles struct {
	device       *uint64
	measure      func(int32, string, deletedIdentity) (uint64, bool)
	rows         map[deletedIdentity]*deletedDiskRow
	holder       deletedHolder
	entry        deletedFileFields
	measurements int
	limited      bool
}

func newDeletedFiles(device *uint64, measure func(int32, string, deletedIdentity) (uint64, bool)) *deletedFiles {
	return &deletedFiles{device: device, measure: measure, rows: make(map[deletedIdentity]*deletedDiskRow)}
}

func (files *deletedFiles) consume(field string) {
	field = strings.TrimLeft(field, "\n")
	if field == "" {
		return
	}
	value := field[1:]
	entry := &files.entry
	switch field[0] {
	case 'p', 'f':
		files.flush()
		if field[0] == 'p' {
			pid, _ := strconv.ParseInt(value, 10, 32)
			files.holder = deletedHolder{PID: int32(pid)}
		} else {
			entry.fd = value
		}
	case 'c':
		files.holder.Command = value
	case 'D':
		device, err := strconv.ParseUint(value, 0, 64)
		entry.id.device, entry.hasDevice = device, err == nil
	case 'i':
		entry.id.inode, _ = strconv.ParseUint(value, 10, 64)
	case 'k':
		entry.links = value
	case 't':
		entry.kind = value
	case 'n':
		entry.name = strings.TrimSuffix(value, " (deleted)")
	case 's':
		size, err := strconv.ParseUint(value, 10, 64)
		entry.logical, entry.hasSize = size, err == nil
	}
}

func (files *deletedFiles) flush() {
	entry := files.entry
	files.entry = deletedFileFields{}
	if entry.fd == "" || files.holder.PID <= 0 || entry.kind != "REG" || entry.links != "0" {
		return
	}
	if !entry.hasDevice || !entry.hasSize || entry.id.inode == 0 {
		files.limited = true
		return
	}
	if files.device != nil && entry.id.device != *files.device {
		return
	}
	row := files.rows[entry.id]
	if row == nil {
		if len(files.rows) >= 4096 {
			files.limited = true
			return
		}
		row = &deletedDiskRow{Logical: entry.logical}
		if hosthelper.DiskPathAllowed(entry.name) {
			row.Path = entry.name
		}
		files.rows[entry.id] = row
	}
	if row.Allocated == nil && files.measurements < 4096 {
		files.measurements++
		if amount, ok := files.measure(files.holder.PID, entry.fd, entry.id); ok {
			row.Allocated = &amount
		}
	}
	for _, holder := range row.Holders {
		if holder.PID == files.holder.PID {
			return
		}
	}
	if len(row.Holders) < 8 {
		row.Holders = append(row.Holders, files.holder)
	} else {
		row.HoldersOmitted = true
	}
}

func (files *deletedFiles) report() map[string]any {
	files.flush()
	var logical, allocated uint64
	var measured int
	rows := make([]deletedDiskRow, 0, len(files.rows))
	for _, row := range files.rows {
		logical += row.Logical
		if row.Allocated != nil {
			measured++
			allocated += *row.Allocated
		}
		rows = append(rows, *row)
	}
	sort.Slice(rows, func(left, right int) bool {
		if rows[left].Logical == rows[right].Logical {
			return rows[left].Path < rows[right].Path
		}
		return rows[left].Logical > rows[right].Logical
	})
	return map[string]any{"deleted_files": rows[:min(len(rows), diskRowLimit)], "unique_files": len(rows),
		"files_omitted_from_top": max(0, len(rows)-diskRowLimit), "total_logical_bytes": logical,
		"measured_allocated_bytes": allocated, "files_with_measured_allocation": measured, "files_with_unknown_allocation": len(rows) - measured,
		"incomplete_records_or_limits": files.limited,
		"coverage":                     "按设备和 inode 去重，仅当前 SSH 账户可见，零条不代表全机没有。已分配字节只累计本次能核验的打开描述符，逻辑字节不能用于推算回收量。"}
}

func deletedAllocation(pid int32, descriptor string, identity deletedIdentity) (uint64, bool) {
	if _, err := strconv.ParseUint(descriptor, 10, 32); err != nil {
		return 0, false
	}
	var info unix.Stat_t
	name := "/proc/" + strconv.FormatInt(int64(pid), 10) + "/fd/" + descriptor
	if err := unix.Stat(name, &info); err != nil || info.Dev != identity.device || info.Ino != identity.inode ||
		info.Nlink != 0 || info.Mode&unix.S_IFMT != unix.S_IFREG || info.Blocks < 0 {
		return 0, false
	}
	return uint64(info.Blocks) * 512, true
}

func diskOpenDeleted(parent context.Context, device *uint64) diskResult {
	if _, err := executable("lsof"); err != nil {
		return diskError("not_detected", "未找到 lsof，无法查询已删除但仍打开的文件")
	}
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	files := newDeletedFiles(device, deletedAllocation)
	args := []string{"-nP", "-w", "-s", "+L1", "-F0pcftDiksn"}
	diagnostic, err := diskRecords(ctx, "lsof", append([]string{"-Di"}, args...), 0, files.consume)
	if err != nil && ctx.Err() == nil && strings.Contains(diagnostic, "unsupported option: -D") {
		files = newDeletedFiles(device, deletedAllocation)
		diagnostic, err = diskRecords(ctx, "lsof", args, 0, files.consume)
	}
	result := diskOK(files.report())
	var exit *exec.ExitError
	if ctx.Err() == nil && diagnostic == "" && len(files.rows) == 0 && errors.As(err, &exit) && exit.ExitCode() == 1 {
		err = nil
	}
	result.commandStatus(ctx, diagnostic, err, len(files.rows) > 0)
	result.partial = true
	return result
}

func readDeletedFiles(ctx context.Context) (any, string, bool) {
	result := diskOpenDeleted(ctx, nil)
	return result.data, result.status, result.partial
}
