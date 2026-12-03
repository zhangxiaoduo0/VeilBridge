package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const auditWindow = 1 << 20

type auditSummary struct {
	Available bool
	Partial   bool
	Requests  int
	Replaced  int64
	Failures  int
	P95       *int
	Statuses  map[int]int
}

func summarizeAudit(path string) (auditSummary, error) {
	summary := auditSummary{Statuses: make(map[int]int)}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return summary, nil
	}
	if err != nil {
		return summary, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return summary, err
	}
	if !info.Mode().IsRegular() {
		return summary, errors.New("audit log must be a regular file")
	}
	summary.Available = true
	start := max(0, info.Size()-auditWindow)
	summary.Partial = start > 0
	readStart := max(0, start-1)
	data, err := io.ReadAll(io.NewSectionReader(file, readStart, info.Size()-readStart))
	if err != nil {
		return summary, err
	}
	if summary.Partial {
		_, data, _ = bytes.Cut(data, []byte{'\n'})
	}
	var durations []int
	for len(data) > 0 {
		line, rest, complete := bytes.Cut(data, []byte{'\n'})
		if !complete {
			break
		}
		data = rest
		status, replaced, duration, failed, ok := parseAuditEvent(string(line))
		if !ok {
			continue
		}
		summary.Requests++
		summary.Replaced += int64(replaced)
		if status != 0 {
			summary.Statuses[status]++
		}
		if status >= 400 || failed {
			summary.Failures++
		}
		if duration >= 0 {
			durations = append(durations, duration)
		}
	}
	if len(durations) > 0 {
		sort.Ints(durations)
		summary.P95 = &durations[(95*len(durations)+99)/100-1]
	}
	return summary, nil
}

func parseAuditEvent(line string) (status, replaced, duration int, failed, ok bool) {
	duration = -1
	fields := strings.Fields(line)
	if len(fields) < 3 || fields[2] == "upstream" {
		return
	}
	if _, err := time.Parse("2006/01/02 15:04:05", fields[0]+" "+fields[1]); err != nil {
		return
	}
	for _, field := range fields[2:] {
		key, value, found := strings.Cut(field, "=")
		if !found {
			continue
		}
		if key == "error" && value != "" {
			failed, ok = true, true
		}
		number, err := strconv.ParseUint(value, 10, 31)
		if err != nil {
			continue
		}
		switch key {
		case "status":
			if number >= 100 && number <= 599 {
				status, ok = int(number), true
			}
		case "transformed":
			replaced, ok = int(number), true
		case "duration_ms":
			duration = int(number)
		}
	}
	return
}
