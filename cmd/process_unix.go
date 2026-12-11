//go:build unix

package cmd

import (
	"os/exec"
	"syscall"
)

const connectionRefused = syscall.ECONNREFUSED

func detachProcess(process *exec.Cmd) {
	process.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
