package cmd

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

const connectionRefused = windows.WSAECONNREFUSED

func detachProcess(process *exec.Cmd) {
	process.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
}
