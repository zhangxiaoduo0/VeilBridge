package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"openstudy/internal/hosthelper"
)

func TestDiskEvidenceDescendsAndCountsAllocatedBytes(t *testing.T) {
	for _, tool := range []string{"du", "find"} {
		if _, err := executable(tool); err != nil {
			t.Skip(err)
		}
	}
	root := t.TempDir()
	project := filepath.Join(root, "exports")
	if err := os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(project, "old report.tsv")
	if err := os.WriteFile(name, bytes.Repeat([]byte("x"), 2<<20), 0600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().Add(-90 * 24 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(name, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(name, filepath.Join(project, "same-inode.tsv")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(project, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	filesystem := inspectDisk(ctx, hosthelper.DiskQuery{Action: "filesystem", Path: root})
	if filesystem.status != "ok" || filesystem.data["used_bytes"].(uint64) == 0 {
		t.Fatalf("filesystem query failed: %+v", filesystem)
	}
	usage := inspectDisk(ctx, hosthelper.DiskQuery{Action: "usage", Path: root})
	children := usage.data["largest_children"].([]diskRow)
	if usage.status != "ok" || usage.partial || len(children) != 1 || children[0].Path != project || children[0].Bytes < 2<<20 {
		t.Fatalf("directory query failed: %+v", usage)
	}
	files := inspectDisk(ctx, hosthelper.DiskQuery{Action: "files", Path: project, OlderDays: 60, MinMiB: 1})
	if files.status != "ok" || files.partial || files.data["unique_matching_files"] != uint64(1) ||
		files.data["matching_allocated_bytes"].(uint64) < 2<<20 || files.data["newest_matching_modified_at"] != stamp.UTC().Format(time.RFC3339) {
		t.Fatalf("file evidence double-counted a hard link or lost the timestamp: %+v", files)
	}
	linked := inspectDisk(ctx, hosthelper.DiskQuery{Action: "usage", Path: filepath.Join(root, "link")})
	if linked.status != "unavailable" {
		t.Fatalf("a symlink was queried as a directory: %+v", linked)
	}
}

func TestDiskUsageRetainsPermissionLimitedRows(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged fixture")
	}
	if _, err := executable("du"); err != nil {
		t.Skip(err)
	}
	root := t.TempDir()
	blocked := filepath.Join(root, "blocked")
	if err := os.Mkdir(blocked, 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(blocked, 0700) })
	readable := filepath.Join(root, "readable")
	if err := os.Mkdir(readable, 0700); err != nil {
		t.Fatal(err)
	}
	result := inspectDisk(context.Background(), hosthelper.DiskQuery{Action: "usage", Path: root})
	if !result.partial || !result.permission || result.status != "ok" || !strings.Contains(result.data["reason"].(string), "不能计为零") {
		t.Fatalf("permission-limited scan lost its evidence or coverage: %+v", result)
	}
}

func TestDiskActivityReportsRotationsAndSampleWithoutRawData(t *testing.T) {
	root := t.TempDir()
	oldest := time.Date(2025, 5, 1, 0, 0, 0, 0, time.UTC)
	latest := oldest.Add(48 * time.Hour)
	for name, text := range map[string]string{
		"auth.log": "2025-05-03T00:00:00Z host sudo: SECRET_USER : TTY=unknown ; COMMAND=/usr/bin/docker exec SECRET_ARGUMENT\n" +
			"2025-05-03T00:00:01Z host sshd[42]: Failed password for SECRET_USER from 192.0.2.10 port 22 ssh2\n",
		"auth.log.1": "rotated fixture", "secure-20250501.gz": "compressed fixture metadata", "secure-not-a-rotation": "ignore",
	} {
		name = filepath.Join(root, name)
		if err := os.WriteFile(name, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		stamp := oldest
		if filepath.Base(name) == "auth.log" {
			stamp = latest
		}
		if err := os.Chtimes(name, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	result := diskAuthActivity(root)
	encoded, err := json.Marshal(result.data)
	text := string(encoded)
	if err != nil || result.status != "ok" || result.partial || result.data["oldest_modified_at"] != oldest.Format(time.RFC3339) || result.data["newest_modified_at"] != latest.Format(time.RFC3339) {
		t.Fatalf("log activity metadata is incomplete: %s (%v)", text, err)
	}
	for _, want := range []string{`auth.log.1"`, `secure-20250501.gz`, `"sudo_docker_ps_or_exec_lines":1`, `"ssh_failed_lines":1`} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %s in %s", want, text)
		}
	}
	for _, unexpected := range []string{"SECRET_", "192.0.2.10", "auth.log.1.gz", "secure-not-a-rotation"} {
		if strings.Contains(text, unexpected) {
			t.Fatalf("unexpected %s in metadata: %s", unexpected, text)
		}
	}
}

func TestDiskScriptIndicatorsDoNotDiscloseSource(t *testing.T) {
	name := filepath.Join(t.TempDir(), "queue.sh")
	const script = "while true; do\n  sudo docker ps\n  sudo docker exec CONTAINER SECRET_ARGUMENT\n  sleep 1\ndone\n"
	if err := os.WriteFile(name, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	result := diskScriptIndicators(name)
	encoded, err := json.Marshal(result.data)
	text := string(encoded)
	if err != nil || result.status != "ok" || !strings.Contains(text, `"while_loop":true`) || !strings.Contains(text, `"sudo_docker_exec_in_loop":true`) ||
		!strings.Contains(text, `"sleep_seconds_in_loop":1`) || strings.Contains(text, "SECRET_ARGUMENT") {
		t.Fatalf("missing safe queue indicators: %s (%v)", text, err)
	}
}

func TestDiskDeletedFieldsAggregateDeviceAndInode(t *testing.T) {
	const fields = "p100\x00ccron\x00\nf6\x00tREG\x00D0x802\x00i123\x00k0\x00s9000\x00n/tmp/file (deleted)\x00\n" +
		"f7\x00tREG\x00D0x802\x00i123\x00k0\x00s9000\x00n/tmp/file (deleted)\x00\n" +
		"p200\x00cbash\x00\nf8\x00tREG\x00D0x802\x00i123\x00k0\x00s9000\x00n/tmp/file (deleted)\x00\n" +
		"f9\x00tREG\x00D0x803\x00i123\x00k0\x00s77\x00n/tmp/other (deleted)\x00\n"
	device := uint64(0x802)
	var measured []string
	files := newDeletedFiles(&device, func(pid int32, descriptor string, identity deletedIdentity) (uint64, bool) {
		measured = append(measured, descriptor)
		return 4096, true
	})
	for field := range strings.SplitSeq(fields, "\x00") {
		files.consume(field)
	}
	result := files.report()
	rows := result["deleted_files"].([]deletedDiskRow)
	if len(rows) != 1 || rows[0].Logical != 9000 || len(rows[0].Holders) != 2 || rows[0].Path != "/tmp/file" ||
		result["total_logical_bytes"] != uint64(9000) || result["measured_allocated_bytes"] != uint64(4096) || len(measured) != 1 {
		t.Fatalf("deleted file counters do not represent unique inodes: %+v", result)
	}
}

func TestDiskDeletedAllocationChecksDescriptorIdentity(t *testing.T) {
	name := filepath.Join(t.TempDir(), "fixture")
	file, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.Write([]byte("allocated data")); err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(16 << 20); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	identity := deletedIdentity{device: stat.Dev, inode: stat.Ino}
	allocation, ok := deletedAllocation(int32(os.Getpid()), "not-a-number", identity)
	if ok || allocation != 0 {
		t.Fatal("non-numeric descriptor was accepted")
	}
	descriptor := strconv.FormatUint(uint64(file.Fd()), 10)
	allocation, ok = deletedAllocation(int32(os.Getpid()), descriptor, identity)
	if !ok || allocation != uint64(stat.Blocks)*512 || allocation >= uint64(info.Size()) {
		t.Fatalf("allocation should measure blocks, not sparse logical size: %d (%t)", allocation, ok)
	}
	identity.inode++
	if _, ok := deletedAllocation(int32(os.Getpid()), descriptor, identity); ok {
		t.Fatal("reused descriptor identity was accepted")
	}
}
