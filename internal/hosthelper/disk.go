package hosthelper

import (
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxDiskMiB = 1048576

type DiskQuery struct {
	Action    string `json:"action"`
	Path      string `json:"path,omitempty"`
	PID       int32  `json:"pid,omitempty"`
	OlderDays int    `json:"older_days,omitempty"`
	MinMiB    int    `json:"min_mib,omitempty"`
}

func (query DiskQuery) Valid() bool {
	if query.Action == "process_tree" || query.Action == "log_activity" {
		return query.Path == "" && query.OlderDays == 0 && query.MinMiB == 0 &&
			((query.Action == "process_tree" && query.PID > 0) || (query.Action == "log_activity" && query.PID == 0))
	}
	if query.PID != 0 || !DiskPathAllowed(query.Path) {
		return false
	}
	if query.Action == "files" {
		return query.OlderDays >= 0 && query.OlderDays <= 3650 && query.MinMiB >= 0 && query.MinMiB <= MaxDiskMiB
	}
	if query.OlderDays != 0 || query.MinMiB != 0 {
		return false
	}
	switch query.Action {
	case "filesystem", "usage", "open_deleted", "references":
		return true
	case "script_indicators":
		return strings.HasSuffix(query.Path, ".sh")
	default:
		return false
	}
}

func DiskPathAllowed(name string) bool {
	if len(name) > 512 || !utf8.ValidString(name) || !path.IsAbs(name) || path.Clean(name) != name || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return false
	}
	for _, root := range []string{"/proc", "/sys", "/dev", "/run"} {
		if name == root || strings.HasPrefix(name, root+"/") {
			return false
		}
	}
	return true
}
