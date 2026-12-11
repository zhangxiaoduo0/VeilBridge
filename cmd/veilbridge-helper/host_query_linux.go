package main

import (
	"context"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/landlock-lsm/go-landlock/landlock"
	landlocksys "github.com/landlock-lsm/go-landlock/landlock/syscall"
	"golang.org/x/sys/unix"
)

const hostQueryShell = "sandbox-query-shell"
const hostQueryScratch = "/dev/shm"

type hostQueryReport struct {
	ExitCode  int    `json:"exit_code"`
	Output    string `json:"output"`
	Truncated bool   `json:"output_truncated"`
}

func hostFilesystemQuery(ctx context.Context, script string) (any, string, bool) {
	bwrap, err := executable("bwrap")
	if err != nil {
		return map[string]string{"reason": err.Error()}, "unavailable", true
	}
	abi, err := landlocksys.LandlockGetABIVersion()
	if err != nil || abi < 3 {
		return map[string]string{"reason": "主机文件查询需要启用 Landlock ABI 3 或更高版本"}, "unavailable", true
	}
	helper, err := os.Executable()
	if err != nil {
		return map[string]string{"reason": "无法定位隔离启动程序"}, "unavailable", true
	}
	result, err := runHostQuerySandbox(ctx, bwrap, helper, script)
	if err != nil {
		return map[string]string{"reason": err.Error(), "requirements": "需要 Bash、可用的非特权用户命名空间、Bubblewrap 和 Landlock ABI 3"}, "unavailable", true
	}
	return result, "ok", result.Truncated || result.ExitCode != 0
}

func runHostQuerySandbox(ctx context.Context, bwrap, helper, script string) (hostQueryReport, error) {
	const launcher = "/dev/veilbridge-query"
	args := []string{"--ro-bind", "/", "/",
		"--proc", "/proc", "--remount-ro", "/proc",
		"--tmpfs", "/sys", "--remount-ro", "/sys",
		"--tmpfs", "/run", "--remount-ro", "/run",
		"--tmpfs", "/dev",
		"--dev-bind", "/dev/null", "/dev/null", "--dev-bind", "/dev/zero", "/dev/zero",
		"--dev-bind", "/dev/random", "/dev/random", "--dev-bind", "/dev/urandom", "/dev/urandom",
		"--size", "8388608", "--tmpfs", hostQueryScratch,
		"--ro-bind", helper, launcher, "--remount-ro", "/dev",
		"--setenv", "HOME", hostQueryScratch, "--setenv", "TMPDIR", hostQueryScratch,
		"--setenv", "GOMAXPROCS", "1", "--chdir", "/"}
	output, code, truncated, err := runQuerySandbox(ctx, bwrap, 20*time.Second, script, args, []string{launcher, hostQueryShell})
	return hostQueryReport{ExitCode: code, Output: output, Truncated: truncated}, err
}

func startHostQueryShell(nonce string) {
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return
	}
	for _, row := range strings.Split(strings.TrimSpace(string(mounts)), "\n") {
		if !hostQueryMountAllowed(row) {
			return
		}
	}
	const writes = landlocksys.AccessFSWriteFile | landlocksys.AccessFSTruncate | landlocksys.AccessFSRefer |
		landlocksys.AccessFSRemoveDir | landlocksys.AccessFSRemoveFile | landlocksys.AccessFSMakeDir | landlocksys.AccessFSMakeReg |
		landlocksys.AccessFSMakeSym | landlocksys.AccessFSMakeSock | landlocksys.AccessFSMakeFifo | landlocksys.AccessFSMakeChar |
		landlocksys.AccessFSMakeBlock
	policy := landlock.Config{HandledAccessFS: writes}
	fd, flags, err := policy.NewRulesetFD(landlock.RWDirs(hostQueryScratch).WithRefer(), landlock.RWFiles("/dev/null"))
	if err != nil || fd < 0 {
		return
	}
	defer unix.Close(fd)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil || landlocksys.LandlockRestrictSelf(fd, flags) != nil {
		return
	}
	args := queryShellArgs("8")
	args = append(args, nonce)
	_ = unix.Exec(args[0], args, os.Environ())
}

func hostQueryMountAllowed(row string) bool {
	fields := strings.SplitN(row, " ", 7)
	if len(fields) != 7 || fields[4] == "" || fields[5] == "" {
		return false
	}
	if strings.HasPrefix(fields[5]+",", "ro,") {
		return true
	}
	switch fields[4] {
	case hostQueryScratch, "/dev/zero", "/dev/random", "/dev/urandom", "/dev/null":
		return true
	default:
		return false
	}
}
