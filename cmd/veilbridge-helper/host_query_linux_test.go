package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"openstudy/internal/hosthelper"
)

func TestHostQuerySandboxReadsDirectoriesAndProtectsSources(t *testing.T) {
	bwrap, helper := os.Getenv("VEILBRIDGE_TEST_BWRAP"), os.Getenv("VEILBRIDGE_TEST_HELPER")
	if bwrap == "" || helper == "" {
		t.Skip("set VEILBRIDGE_TEST_BWRAP and VEILBRIDGE_TEST_HELPER to absolute executable paths on a disposable Linux host")
	}
	if !filepath.IsAbs(bwrap) || !filepath.IsAbs(helper) || os.Geteuid() == 0 {
		t.Fatal("absolute executable paths and a non-root Linux user are required")
	}
	root := t.TempDir()
	project := filepath.Join(root, "projects", "large")
	if err := os.MkdirAll(project, 0700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(project, "queue.sh")
	contents := []byte("#!/bin/sh\nwhile true; do\n  echo queued\n  sleep 2\ndone\n")
	if err := os.WriteFile(source, contents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "archive"), bytes.Repeat([]byte("fixture"), 65536), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "restricted"), []byte("restricted fixture"), 0000); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(root, "service-fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	peer, err := unix.Open(fifo, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(peer)
	query := fmt.Sprintf(`
set -e
export fixture=%q project=%q original=%q
test "$(id -u)" = %d
du -xk -d 1 "$fixture/projects" | sort -n | grep -F "$project"
find "$project" -type f -size +128k -printf 'large-file=%%f\n'
cp "$original" "$TMPDIR/script-copy"
printf 'scratch\n' >> "$TMPDIR/script-copy"
grep -E 'while|sleep|scratch' "$TMPDIR/script-copy" | awk '{$1=$1; print}'
if printf edit >> "$original"; then exit 10; fi
if touch "$fixture/new"; then exit 11; fi
if mv "$original" "$fixture/moved"; then exit 12; fi
if cat "$fixture/restricted"; then exit 13; fi
if (exec 9<>/dev/tcp/127.0.0.1/7); then exit 14; fi
if printf signal > "$fixture/service-fifo"; then exit 15; fi
if flock -n "$original" true; then exit 16; fi
test ! -e /run/docker.sock && test ! -e /sys/kernel
printf 'query-complete\n'
`, root, project, source, os.Geteuid())
	result, err := runHostQuerySandbox(context.Background(), bwrap, helper, query)
	if err != nil || result.ExitCode != 0 || result.Truncated {
		t.Fatalf("query failed: %+v (%v)", result, err)
	}
	for _, item := range []string{project, "large-file=archive", "while true; do", "sleep 2", "scratch", "query-complete"} {
		if !strings.Contains(result.Output, item) {
			t.Errorf("missing %q in %q", item, result.Output)
		}
	}
	current, err := os.ReadFile(source)
	if err != nil || !bytes.Equal(current, contents) {
		t.Fatalf("source changed: %q (%v)", current, err)
	}
	for _, name := range []string{"new", "moved"} {
		if _, err := os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Errorf("unexpected host file %q: %v", name, err)
		}
	}
	if size, err := unix.Read(peer, make([]byte, 16)); size > 0 || err != unix.EAGAIN {
		t.Fatalf("host FIFO was affected: size=%d err=%v", size, err)
	}
	result, err = runHostQuerySandbox(context.Background(), bwrap, helper, `test ! -e "$TMPDIR/script-copy" && exit 9`)
	if err != nil || result.ExitCode != 9 {
		t.Fatalf("scratch persisted or exit code lost: %+v (%v)", result, err)
	}
	result, err = runHostQuerySandbox(context.Background(), bwrap, helper, `printf '%20000s\n' x`)
	if err != nil || !result.Truncated {
		t.Fatalf("output limit was not reported: truncated=%v err=%v", result.Truncated, err)
	}
	if _, err := runHostQuerySandbox(context.Background(), "/usr/bin/true", helper, "exit 0"); err == nil {
		t.Fatal("isolation failure was reported as successful")
	}
	if _, _, _, err := runQuerySandbox(context.Background(), "/usr/bin/printf", 5*time.Second, "",
		[]string{"VEILBRIDGE_QUERY_READY_FAKE\n"}, nil); err == nil {
		t.Fatal("untrusted output was accepted as the isolation startup marker")
	}
}

func TestHostQueryRejectsUnexpectedWritableMounts(t *testing.T) {
	for _, row := range []string{
		"1 2 0:1 / / ro,nosuid - rootfs rootfs rw",
		"2 1 0:2 / /home/user\\040data ro,nosuid - tmpfs tmpfs rw",
		"3 1 0:3 / /dev/shm rw,nosuid - tmpfs tmpfs rw",
	} {
		if !hostQueryMountAllowed(row) {
			t.Fatalf("safe mount rejected: %s", row)
		}
	}
	for _, row := range []string{
		"4 1 0:4 / /home/user rw,nosuid - tmpfs tmpfs rw",
		"5 1 0:5 / /dev/shm/escape rw,nosuid - tmpfs tmpfs rw",
		"invalid",
	} {
		if hostQueryMountAllowed(row) {
			t.Fatalf("unexpected writable mount accepted: %s", row)
		}
	}
}

func TestHostDeletedFilesCorrelateWithProcess(t *testing.T) {
	if _, err := executable("lsof"); err != nil {
		t.Skip(err)
	}
	name := filepath.Join(t.TempDir(), "deleted-queue-output")
	file, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := file.Truncate(420000); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	data, status, partial := readDeletedFiles(context.Background())
	fields, _ := data.(map[string]any)
	rows, _ := fields["deleted_files"].([]deletedDiskRow)
	found := false
	for _, row := range rows {
		for _, holder := range row.Holders {
			found = found || row.Path == name && row.Logical == 420000 && holder.PID == int32(os.Getpid())
		}
	}
	if status != "ok" || !partial || !found {
		t.Fatalf("open deleted file not found: %s %v %v", status, partial, data)
	}
	data, status, _ = collect(context.Background(), hosthelper.Request{Kind: "process", PID: int32(os.Getpid())})
	if status != "ok" || !strings.Contains(fmt.Sprint(data), "PPID") || !strings.Contains(fmt.Sprint(data), fmt.Sprint(os.Getpid())) {
		t.Fatalf("process missing: %s %v", status, data)
	}
}
