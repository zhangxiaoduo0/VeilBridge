package main

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type directoryUsage struct {
	Path    string `json:"path"`
	Bytes   uint64 `json:"allocated_bytes"`
	Partial bool   `json:"partial,omitempty"`
}

func hostStorage(ctx context.Context) (any, string, bool) {
	filesystems, status, partial := readHostCommand(ctx, "df", "-kP", "-l", "-x", "tmpfs", "-x", "devtmpfs")
	if status != "ok" {
		return nil, status, partial
	}
	paths := []string{"/", "/usr", "/root", "/var/lib", "/var/log", "/var/cache", "/var/www", "/var/tmp", "/opt", "/srv", "/home", "/tmp"}
	usage := make([]directoryUsage, 0, len(paths))
	var omitted []string
	var largest []directoryUsage
	for _, name := range paths {
		scanCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		row, children, found := scanDirectory(scanCtx, name)
		cancel()
		if !found {
			omitted = append(omitted, name)
			continue
		}
		usage = append(usage, row)
		partial = partial || row.Partial
		if name == "/var/log" || name == "/var/cache" || name == "/var/lib" {
			largest = append(largest, children...)
		}
	}
	sort.Slice(usage, func(left, right int) bool { return usage[left].Bytes > usage[right].Bytes })
	sort.Slice(largest, func(left, right int) bool { return largest[left].Bytes > largest[right].Bytes })
	return map[string]any{"filesystems_kib": filesystems, "directory_totals": usage, "largest_log_cache_data_entries": largest[:min(len(largest), 12)],
		"unmeasured_paths": omitted,
		"coverage":         "目录用量按同一文件系统统计；根目录汇总了当前账户可读的文件和目录，无权限子目录会标为 partial，不能等同于已用空间。"}, "ok", partial || len(omitted) != 0
}

func scanDirectory(ctx context.Context, root string) (directoryUsage, []directoryUsage, bool) {
	var metadata unix.Stat_t
	if err := unix.Lstat(root, &metadata); err != nil || metadata.Mode&unix.S_IFMT != unix.S_IFDIR {
		return directoryUsage{}, nil, false
	}
	totalMissing := false
	device := metadata.Dev
	total := directoryUsage{Path: root}
	children := make(map[string]*directoryUsage)
	entries := 0
	hardlinks := make(map[uint64]bool)
	err := filepath.WalkDir(root, func(name string, entry os.DirEntry, walkErr error) error {
		entries++
		if ctx.Err() != nil || entries > 20000 {
			total.Partial = true
			return filepath.SkipAll
		}
		var child *directoryUsage
		if name != root {
			component, _, _ := strings.Cut(strings.TrimPrefix(name, root+"/"), "/")
			child = children[component]
			if child == nil {
				child = &directoryUsage{Path: filepath.Join(root, component)}
				children[component] = child
			}
		}
		if walkErr != nil {
			total.Partial = true
			if child != nil {
				child.Partial = true
			}
			return nil
		}
		info, err := entry.Info()
		var stat *syscall.Stat_t
		if err == nil {
			stat, _ = info.Sys().(*syscall.Stat_t)
		}
		if stat == nil {
			totalMissing = true
			if child != nil {
				child.Partial = true
			}
			return nil
		}
		if stat.Dev != device {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if info.Mode().IsRegular() && stat.Nlink > 1 {
			if hardlinks[stat.Ino] {
				return nil
			}
			hardlinks[stat.Ino] = true
		}
		if stat.Blocks > 0 {
			bytes := uint64(stat.Blocks) * 512
			total.Bytes += bytes
			if child != nil {
				child.Bytes += bytes
			}
		}
		return nil
	})
	total.Partial = total.Partial || err != nil
	totalMissing = totalMissing || err != nil
	rows := make([]directoryUsage, 0, len(children))
	for _, child := range children {
		if child.Bytes > 0 {
			child.Partial = child.Partial || total.Partial
			rows = append(rows, *child)
		}
	}
	total.Partial = total.Partial || totalMissing
	return total, rows, true
}
