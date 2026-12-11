package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"openstudy/internal/hosthelper"
)

func main() {
	if os.Geteuid() == 0 {
		os.Exit(2)
	}
	if len(os.Args) == 3 && os.Args[1] == hostQueryShell {
		startHostQueryShell(os.Args[2])
		os.Exit(1)
	}
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	timer := time.AfterFunc(32*time.Second, func() { os.Exit(1) })
	defer timer.Stop()
	input, err := io.ReadAll(io.LimitReader(os.Stdin, 24577))
	var query hosthelper.Request
	if err != nil || len(input) > 24576 || hosthelper.Decode(bytes.NewReader(input), &query) != nil || !query.Valid() {
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Second)
	defer cancel()
	var data any
	var status string
	var partial bool
	var evidence []byte
	if query.Kind == "auth_query" {
		data, status, partial, evidence = authEvidenceQuery(ctx, query)
	} else {
		data, status, partial = collect(ctx, query)
	}
	payload, err := json.Marshal(data)
	if err != nil || len(payload) > hosthelper.MaxReport-1024 {
		status, partial, payload = "unavailable", true, nil
	}
	if err := json.NewEncoder(os.Stdout).Encode(hosthelper.Report{Version: hosthelper.Version, Kind: query.Kind, Status: status,
		CollectedAt: time.Now().UTC(), Partial: partial, Data: payload, Evidence: evidence}); err != nil {
		os.Exit(1)
	}
}

func collect(ctx context.Context, query hosthelper.Request) (any, string, bool) {
	switch query.Kind {
	case "probe":
		return struct{}{}, "ok", false
	case "storage":
		return hostStorage(ctx)
	case "disk_evidence":
		return diskEvidence(ctx, query)
	case "host_query":
		return hostFilesystemQuery(ctx, query.Script)
	case "deleted_files":
		return readDeletedFiles(ctx)
	case "process":
		return readHostCommand(ctx, "ps", "-p", strconv.FormatInt(int64(query.PID), 10),
			"-o", "pid,ppid,user,etimes,pcpu,pmem,comm")
	case "services":
		return readHostCommand(ctx, "systemctl", "--no-pager", "--no-legend", "--plain", "list-units", "--type=service", "--all")
	case "service":
		return readHostCommand(ctx, "systemctl", "--no-pager", "show", "-p", "Id,LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus", "--", query.Unit)
	case "ports":
		return readHostCommand(ctx, "ss", "-H", "-lntu")
	case "fail2ban_status":
		return readFail2banStatus(ctx, query.Jail)
	default:
		return dockerDiagnostics(ctx, query.Kind)
	}
}

type boundedOutput struct {
	buffer    bytes.Buffer
	truncated bool
}

func (output *boundedOutput) Write(data []byte) (int, error) {
	const limit = 16 << 10
	if output.buffer.Len()+len(data) > limit {
		output.truncated = true
		_, _ = output.buffer.Write(data[:limit-output.buffer.Len()])
		return 0, errors.New("output limit")
	}
	return output.buffer.Write(data)
}

func readHostCommand(ctx context.Context, name string, args ...string) (string, string, bool) {
	for _, directory := range []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"} {
		binary := directory + name
		if _, err := os.Stat(binary); err != nil {
			continue
		}
		command := exec.CommandContext(ctx, binary, args...)
		command.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin", "SYSTEMD_COLORS=0"}
		command.WaitDelay = time.Second
		var output boundedOutput
		command.Stdout = &output
		if err := command.Run(); err != nil && !output.truncated {
			return "", "unavailable", false
		}
		return strings.TrimSpace(output.buffer.String()), "ok", output.truncated
	}
	return "", "unavailable", false
}
