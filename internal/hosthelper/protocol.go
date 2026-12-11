package hosthelper

import (
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const Version = 1
const MaxReport = 64 << 10
const MaxEvidence = 1 << 20
const MaxQueryScript = 4096

type Request struct {
	Kind            string     `json:"kind"`
	Unit            string     `json:"unit,omitempty"`
	Jail            string     `json:"jail,omitempty"`
	PID             int32      `json:"pid,omitempty"`
	Script          string     `json:"script,omitempty"`
	IncludeEvidence bool       `json:"include_evidence,omitempty"`
	Disk            *DiskQuery `json:"disk,omitempty"`
}

var unitPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,119}\.service$`)
var jailPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)

func (request Request) Valid() bool {
	if request.Kind == "disk_evidence" {
		return request.Unit == "" && request.Jail == "" && request.PID == 0 && request.Script == "" && !request.IncludeEvidence &&
			request.Disk != nil && request.Disk.Valid()
	}
	if request.Disk != nil {
		return false
	}
	if request.Kind == "auth_query" || request.Kind == "host_query" {
		return request.Unit == "" && request.Jail == "" && request.PID == 0 &&
			(!request.IncludeEvidence || request.Kind == "auth_query") && strings.TrimSpace(request.Script) != "" &&
			len(request.Script) <= MaxQueryScript && utf8.ValidString(request.Script) && !strings.ContainsRune(request.Script, 0)
	}
	if request.Script != "" || request.IncludeEvidence {
		return false
	}
	switch request.Kind {
	case "process":
		return request.Unit == "" && request.Jail == "" && request.PID > 0
	case "service":
		return unitPattern.MatchString(request.Unit) && request.Jail == "" && request.PID == 0
	case "fail2ban_status":
		return request.Unit == "" && request.PID == 0 && (request.Jail == "" || jailPattern.MatchString(request.Jail))
	case "probe", "storage", "services", "ports", "deleted_files", "docker_networks", "docker_resources", "docker_storage":
		return request.Unit == "" && request.Jail == "" && request.PID == 0
	default:
		return false
	}
}

type Report struct {
	Version     int             `json:"version"`
	Kind        string          `json:"kind"`
	Status      string          `json:"status"`
	CollectedAt time.Time       `json:"collected_at"`
	Partial     bool            `json:"partial,omitempty"`
	Data        json.RawMessage `json:"data,omitempty"`
	Evidence    []byte          `json:"evidence,omitempty"`
}

func Decode(reader io.Reader, target any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}
